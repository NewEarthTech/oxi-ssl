//! Primality testing and RSA prime generation (FIPS 186-5).
//!
//! [`miller_rabin`] is the test of Appendix B.3.1 with random bases from an
//! [`Rng`]. It runs in time that depends on the width of the candidate only:
//! the exponent `w - 1` is shifted right by `a mod 4`, where `2^a` is the
//! largest power of two dividing it, so the squarings of B.3.1 step 4.5 fall
//! on whole windows of the fixed-window exponentiation, and every
//! intermediate value is compared with 1 and `-1` under a mask that says
//! whether it belongs to the sequence.
//!
//! [`generate_rsa_prime`] is one prime of Appendix A.1.3. Trial division
//! reduces each candidate by multiplication: per small prime `s`, the sum of
//! the candidate's 32-bit halves times `2^(32 j) mod s`, then one Barrett
//! step.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_rand::Rng;
use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess};
use zeroize::Zeroize;

use crate::limb;
use crate::{Error, Modulus, Residue, Uint};

/// Trial division uses the odd primes below this bound.
const SIEVE_LIMIT: usize = 1 << 12;
const SMALL_PRIME_COUNT: usize = count_odd_primes();
/// The odd primes below [`SIEVE_LIMIT`].
static SMALL_PRIMES: [u16; SMALL_PRIME_COUNT] = odd_primes();

/// Miller-Rabin rounds for [`is_probable_prime`], whose input may be chosen
/// by an adversary: each round passes a composite with probability at most
/// 1/4, so 64 rounds bound the error by 2^-128.
pub const ADVERSARIAL_ROUNDS: usize = 64;

/// Miller-Rabin rounds for a random candidate of `bits` bits.
///
/// FIPS 186-5 Table B.1, the column with the smaller error probability:
/// 5 rounds for 1024-bit primes and 4 from 1536 bits. Below 1024 bits the
/// table has no row, so the adversarial count applies.
pub fn rsa_rounds(bits: usize) -> usize {
    match bits {
        1536.. => 4,
        1024.. => 5,
        _ => ADVERSARIAL_ROUNDS,
    }
}

/// Whether `w` is probably prime, by trial division and
/// [`ADVERSARIAL_ROUNDS`] rounds of Miller-Rabin.
///
/// Values below 2^16 are tested by trial division alone, and the parity of
/// `w` and whether it is below 2^16 show in the timing; past that, the time
/// depends on `w`'s width only.
///
/// # Errors
///
/// [`Error::Rng`] when the generator fails.
pub fn is_probable_prime(w: &Uint, rng: &mut impl Rng) -> Result<Choice, Error> {
    if w.bits_vartime() <= 16 {
        let small = w.as_limbs().first().copied().unwrap_or(0);
        return Ok(Choice::from(u8::from(is_small_prime(small))));
    }
    if !bool::from(w.is_odd()) {
        return Ok(Choice::from(0));
    }
    let sieve = Sieve::new(w.nlimbs());
    let composite = sieve.has_small_factor(w);
    Ok(!composite & miller_rabin(w, ADVERSARIAL_ROUNDS, rng)?)
}

/// FIPS 186-5 Appendix B.3.1: `rounds` rounds of Miller-Rabin on `w` with
/// bases drawn uniformly from `[2, w - 2]`.
///
/// Returns false for an even `w` or one below 5 (both visible in the
/// timing). Otherwise the time depends on `w`'s width only. Each base comes
/// from `len(w) + 64` random bits reduced modulo `w - 3`, then raised by 2,
/// which reaches every base of step 4.2 without a retry loop.
///
/// # Errors
///
/// [`Error::Rng`] when the generator fails.
pub fn miller_rabin(w: &Uint, rounds: usize, rng: &mut impl Rng) -> Result<Choice, Error> {
    let five = Uint::from_u64(5, 1);
    if !bool::from(w.is_odd()) || bool::from(w.ct_lt(&five)) {
        return Ok(Choice::from(0));
    }
    let test = Test::new(w)?;
    let mut all_pass = Choice::from(1);
    for _ in 0..rounds {
        all_pass &= test.round(&test.random_base(rng)?);
    }
    Ok(all_pass)
}

/// Miller-Rabin that stops at the first round a candidate fails, for
/// [`generate_rsa_prime`]: a candidate it rejects is discarded, and the
/// rejection already shows in the timing, so stopping early reveals nothing
/// more. A candidate it accepts runs every round.
fn passes_miller_rabin(w: &Uint, rounds: usize, rng: &mut impl Rng) -> Result<bool, Error> {
    let test = Test::new(w)?;
    for _ in 0..rounds {
        if !bool::from(test.round(&test.random_base(rng)?)) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The per-candidate state of Miller-Rabin.
struct Test {
    modulus: Modulus,
    /// `(w - 1) >> c`, that is `m 2^tail`.
    exponent: Vec<u64>,
    /// `a mod 4`, where `2^a` is the largest power of two dividing `w - 1`.
    c: u64,
    /// `a - c`, a multiple of 4.
    tail: u64,
    w_minus_3: Uint,
    one: Residue,
    minus_one: Residue,
}

impl Test {
    fn new(w: &Uint) -> Result<Self, Error> {
        let modulus = Modulus::new(w)?;
        let mut w_minus_3 = w.clone();
        w_minus_3.sub_assign(&Uint::from_u64(3, 1));
        let mut exponent = w.as_limbs().to_vec();
        if let Some(low) = exponent.first_mut() {
            *low ^= 1;
        }
        let a = trailing_zeros(&exponent);
        let c = a & 3;
        limb::shr_secret(&mut exponent, c);
        Ok(Self {
            one: modulus.one(),
            minus_one: modulus.minus_one(),
            modulus,
            w_minus_3,
            exponent,
            c,
            tail: a - c,
        })
    }

    /// A base for step 4.2, uniform in `[2, w - 2]` to within `2^-64`: `len(w)
    /// + 64` random bits reduced modulo `w - 3`, plus 2, in Montgomery form.
    fn random_base(&self, rng: &mut impl Rng) -> Result<Residue, Error> {
        let mut random = vec![0u8; 8 * self.w_minus_3.nlimbs() + 8];
        let filled = rng.fill_bytes(&mut random);
        let mut base = Uint::from_be_bytes(&random).rem(&self.w_minus_3);
        random.zeroize();
        filled?;
        base.add_assign(&Uint::from_u64(2, 1));
        Ok(self.modulus.to_residue(&base))
    }

    /// One round, steps 4.3 to 4.6: whether `z = base^m` is 1, or one of
    /// `z, z^2, ..., z^(2^(a-1))` is `-1`.
    fn round(&self, base: &Residue) -> Choice {
        let (c, tail) = (self.c, self.tail);
        let one = self.one.as_montgomery().as_limbs();
        let minus_one = self.minus_one.as_montgomery().as_limbs();
        let mut pass = Choice::from(0);
        // With t exponent bits left, a value in the sequence is
        // z^(2^(tail - t)); its index tail - t must stay below a = tail + c
        // for the -1 test, which fails only at t = 0 with c = 0.
        let z = self.modulus.pow_observed(base, &self.exponent, |t, acc| {
            let t = t as u64;
            let in_sequence = limb::choice(1 ^ limb::sbb(tail, t, 0).1);
            let below_a = limb::choice(limb::nonzero(c | t));
            pass |= in_sequence & below_a & limb::eq(acc, minus_one);
            pass |= limb::choice(1 ^ limb::nonzero(t ^ tail)) & limb::eq(acc, one);
        });
        // Indices tail + 1 to tail + 3 count while they stay below a.
        let mut z = z;
        for step in 1..=3u64 {
            z = self.modulus.square(&z);
            let below_a = limb::choice(limb::sbb(step, c, 0).1);
            pass |= below_a & limb::eq(z.as_montgomery().as_limbs(), minus_one);
        }
        pass
    }
}

impl Drop for Test {
    fn drop(&mut self) {
        self.exponent.zeroize();
        self.c.zeroize();
        self.tail.zeroize();
    }
}

/// FIPS 186-5 Appendix A.1.3, step 4 (when `other` is `None`) or step 5
/// (when it holds the first prime): a random probable prime of `bits` bits
/// with `gcd(prime - 1, e) = 1`, at least `sqrt(2) 2^(bits - 1)`, and, for
/// the second prime, more than `2^(bits - 100)` from the first.
///
/// Each candidate has its two top bits set (step 4.2.1), which also meets
/// the bound of step 4.4, and its low bit set (step 4.3). Rejecting a
/// candidate shows in the timing; the value accepted does not. The
/// iteration limits are `5 nlen` for the first prime and `10 nlen` for the
/// second, with `nlen = 2 bits`, and every candidate counts toward them.
///
/// # Errors
///
/// [`Error::InvalidPrimeSize`] for fewer than 16 bits, or fewer than 101
/// with `other`; [`Error::InvalidModulus`] for an even `e`;
/// [`Error::PrimeNotFound`] at the iteration limit; [`Error::Rng`] when the
/// generator fails.
pub fn generate_rsa_prime(
    bits: usize,
    e: &Uint,
    other: Option<&Uint>,
    rng: &mut impl Rng,
) -> Result<Uint, Error> {
    if bits < 16 || (other.is_some() && bits <= 100) {
        return Err(Error::InvalidPrimeSize);
    }
    if !bool::from(e.is_odd()) {
        return Err(Error::InvalidModulus);
    }
    let width = bits.div_ceil(64);
    let e_modulus = if bool::from(e.ct_eq(&Uint::one(1))) {
        None
    } else {
        Some(Modulus::new(e)?)
    };
    let gap = power_of_two(bits.saturating_sub(100), width);
    let limit = if other.is_some() {
        20 * bits
    } else {
        10 * bits
    };
    let rounds = rsa_rounds(bits);
    let sieve = Sieve::new(width);
    let mut bytes = vec![0u8; 8 * width];
    for _ in 0..limit {
        rng.fill_bytes(&mut bytes)?;
        let mut candidate = Uint::from_be_bytes(&bytes);
        set_top_bits(&mut candidate, bits);
        let mut accept = !sieve.has_small_factor(&candidate);
        if let Some(other) = other {
            accept &= distance(&candidate, other).ct_gt(&gap);
        }
        if let Some(e_modulus) = &e_modulus {
            let mut minus_one = candidate.clone();
            minus_one.sub_assign(&Uint::one(1));
            accept &= e_modulus.reduce(&minus_one).inv_mod(e).is_some();
        }
        if !bool::from(accept) {
            continue;
        }
        if passes_miller_rabin(&candidate, rounds, rng)? {
            bytes.zeroize();
            return Ok(candidate);
        }
    }
    bytes.zeroize();
    Err(Error::PrimeNotFound)
}

/// `2^bit` in `width` limbs (zero when it does not fit).
fn power_of_two(bit: usize, width: usize) -> Uint {
    let mut out = Uint::zero(width);
    if let Some(limb) = out.as_limbs_mut().get_mut(bit / 64) {
        *limb = 1 << (bit % 64);
    }
    out
}

/// Keeps the low `bits` bits, then sets bits `bits - 1`, `bits - 2`, and 0.
fn set_top_bits(x: &mut Uint, bits: usize) {
    let limbs = x.as_limbs_mut();
    for (index, limb) in limbs.iter_mut().enumerate() {
        let start = 64 * index;
        if start >= bits {
            *limb = 0;
        } else if bits - start < 64 {
            *limb &= (1u64 << (bits - start)) - 1;
        }
    }
    for bit in [bits - 1, bits - 2, 0] {
        if let Some(limb) = limbs.get_mut(bit / 64) {
            *limb |= 1 << (bit % 64);
        }
    }
}

/// `|x - y|` at the wider of the two widths.
fn distance(x: &Uint, y: &Uint) -> Uint {
    let width = x.nlimbs().max(y.nlimbs());
    let mut diff = x.resize(width).unwrap_or_else(|_| x.clone());
    let negative = diff.sub_assign(y);
    limb::cond_negate(diff.as_limbs_mut(), negative);
    diff
}

/// Trailing zero bits of `words`.
fn trailing_zeros(words: &[u64]) -> u64 {
    let mut count = 0u64;
    let mut found = 0u64;
    for &word in words {
        count += limb::word_trailing_zeros(word) & limb::mask(1 ^ found);
        found |= limb::nonzero(word);
    }
    count
}

/// Remainders of `2^(32 j)` modulo each small prime, for candidates of a
/// fixed width.
struct Sieve {
    /// For prime index `i`, entries `i * halves .. (i + 1) * halves`.
    powers: Vec<u32>,
    halves: usize,
}

impl Sieve {
    fn new(nlimbs: usize) -> Self {
        let halves = 2 * nlimbs;
        let mut powers = Vec::with_capacity(SMALL_PRIME_COUNT * halves);
        for &prime in &SMALL_PRIMES {
            let prime = u64::from(prime);
            let mut power = 1u64;
            for _ in 0..halves {
                powers.push(power as u32);
                power = (power << 32) % prime;
            }
        }
        Self { powers, halves }
    }

    /// Whether a small prime divides `w`. `w` must have the sieve's width
    /// and be larger than every small prime.
    fn has_small_factor(&self, w: &Uint) -> Choice {
        let mut halves = Vec::with_capacity(self.halves);
        for &limb in w.as_limbs() {
            halves.push(limb & 0xffff_ffff);
            halves.push(limb >> 32);
        }
        let mut found = 0u64;
        for (powers, &prime) in self.powers.chunks_exact(self.halves).zip(&SMALL_PRIMES) {
            // Each term is below 2^32 * 2^12, so the sum of up to 2^19 terms
            // fits a word.
            let sum = powers
                .iter()
                .zip(&halves)
                .fold(0u64, |acc, (&p, &h)| acc + u64::from(p) * h);
            found |= 1 ^ limb::nonzero(barrett(sum, u64::from(prime)));
        }
        halves.zeroize();
        limb::choice(found)
    }
}

/// `x mod s` for `2 < s < 2^32`, by one Barrett step and one masked
/// subtraction.
fn barrett(x: u64, s: u64) -> u64 {
    // The quotient estimate is at most one below floor(x / s), so the
    // remainder estimate lies in [0, 2s).
    let mu = (u128::from(u64::MAX) / u128::from(s)) as u64;
    let q = ((u128::from(x) * u128::from(mu)) >> 64) as u64;
    let r = x - q * s;
    let (reduced, borrow) = limb::sbb(r, s, 0);
    reduced ^ (limb::mask(borrow) & (reduced ^ r))
}

/// Primality of a public word by trial division.
fn is_small_prime(w: u64) -> bool {
    w >= 2
        && (2..)
            .take_while(|d| d * d <= w)
            .all(|d| !w.is_multiple_of(d))
}

const fn sieve_flags() -> [bool; SIEVE_LIMIT] {
    let mut composite = [false; SIEVE_LIMIT];
    composite[0] = true;
    composite[1] = true;
    let mut i = 2;
    while i * i < SIEVE_LIMIT {
        if !composite[i] {
            let mut j = i * i;
            while j < SIEVE_LIMIT {
                composite[j] = true;
                j += i;
            }
        }
        i += 1;
    }
    composite
}

const fn count_odd_primes() -> usize {
    let composite = sieve_flags();
    let mut count = 0;
    let mut i = 3;
    while i < SIEVE_LIMIT {
        if !composite[i] {
            count += 1;
        }
        i += 2;
    }
    count
}

const fn odd_primes() -> [u16; SMALL_PRIME_COUNT] {
    let composite = sieve_flags();
    let mut out = [0u16; SMALL_PRIME_COUNT];
    let mut n = 0;
    let mut i = 3;
    while i < SIEVE_LIMIT {
        if !composite[i] {
            out[n] = i as u16;
            n += 1;
        }
        i += 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic test generator (xorshift64*), not for keys.
    struct TestRng(u64);

    impl Rng for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            for byte in dest {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                *byte = (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
            }
            Ok(())
        }
    }

    fn probable(w: &Uint) -> bool {
        is_probable_prime(w, &mut TestRng(7)).is_ok_and(bool::from)
    }

    #[test]
    fn small_primes_table_holds_the_odd_primes_below_4096() {
        assert_eq!(
            (SMALL_PRIMES.first(), SMALL_PRIMES.last(), SMALL_PRIME_COUNT),
            (Some(&3), Some(&4093), 563)
        );
    }

    #[test]
    fn barrett_matches_hardware_remainder() {
        for (x, s) in [
            (u64::MAX, 3u64),
            (1 << 63, 4093),
            (123_456_789, 17),
            (4092, 4093),
            (4093, 4093),
        ] {
            assert_eq!(barrett(x, s), x % s, "{x} mod {s}");
        }
    }

    #[test]
    fn sieve_finds_a_factor_of_a_product_with_a_small_prime() {
        let w = Uint::from_u64(4093 * 1_000_003, 2);
        assert!(bool::from(Sieve::new(2).has_small_factor(&w)));
    }

    #[test]
    fn mersenne_prime_2_127_minus_1_is_prime() {
        let w = Uint::from_limbs(alloc::vec![u64::MAX, u64::MAX >> 1]);
        assert!(probable(&w));
    }

    #[test]
    fn carmichael_number_is_composite() {
        // 3215031751 = 151 * 751 * 28351, a strong pseudoprime to bases 2,
        // 3, 5, and 7.
        assert!(!probable(&Uint::from_u64(3_215_031_751, 1)));
    }

    #[test]
    fn prime_with_many_trailing_zeros_in_w_minus_1_is_prime() {
        // 7 * 2^20 + 1: w - 1 has 20 trailing zero bits.
        assert!(probable(&Uint::from_u64(7_340_033, 1)));
    }

    #[test]
    fn fermat_prime_65537_with_a_wide_representation_is_prime() {
        assert!(probable(&Uint::from_u64(65_537, 3)));
    }

    #[test]
    fn miller_rabin_accepts_5() {
        assert!(miller_rabin(&Uint::from_u64(5, 1), 8, &mut TestRng(1)).is_ok_and(bool::from));
    }

    #[test]
    fn generate_rsa_prime_sets_the_top_two_bits() {
        let e = Uint::from_u64(65_537, 1);
        let p =
            generate_rsa_prime(256, &e, None, &mut TestRng(3)).unwrap_or_else(|_| Uint::zero(4));
        assert_eq!(p.as_limbs()[3] >> 62, 3);
    }
}
