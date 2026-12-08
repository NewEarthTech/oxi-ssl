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
//! [`is_probable_prime_vartime`] tests a public value, such as a
//! Diffie-Hellman modulus read from a file, and stops at the first sign that
//! it is composite.
//!
//! [`generate_rsa_prime`] is one prime of Appendix A.1.3. Trial division
//! reduces each candidate by multiplication: per small prime `s`, the sum of
//! the candidate's 32-bit halves times `2^(32 j) mod s`, then one Barrett
//! step.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_rand::Rng;
use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess};
use zeroize::Zeroizing;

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
    if bool::from(w.ct_lt(&Uint::from_u64(1 << 16, 1))) {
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

/// Whether the public value `w` is probably prime, for values a file or a
/// peer supplies, such as Diffie-Hellman parameters: trial division by the
/// odd primes below 4096, then [`ADVERSARIAL_ROUNDS`] rounds of Miller-Rabin
/// (FIPS 186-5, Appendix B.3.1) with bases drawn as [`miller_rabin`] draws
/// them, stopping at the first round `w` fails.
///
/// The time depends on `w`: a composite with a small factor is refused
/// after the trial division, and any other composite at its first witness.
/// Each random base is a witness for a composite with probability at least
/// 3/4 (Rabin, 1980), so a composite passes all 64 rounds with probability
/// at most 4^-64 = 2^-128, whoever chose it. A prime runs every round. A
/// secret value takes [`is_probable_prime`].
///
/// # Errors
///
/// [`Error::Rng`] when the generator fails.
pub fn is_probable_prime_vartime(w: &Uint, rng: &mut impl Rng) -> Result<bool, Error> {
    if w.bits_vartime() <= 16 {
        return Ok(is_small_prime(w.as_limbs().first().copied().unwrap_or(0)));
    }
    if !bool::from(w.is_odd()) || bool::from(Sieve::new(w.nlimbs()).has_small_factor(w)) {
        return Ok(false);
    }
    let modulus = Modulus::new(w)?;
    let mut w_minus_1 = w.clone();
    w_minus_1.sub_assign(&Uint::one(1));
    let limbs = w_minus_1.as_limbs();
    let a = limbs
        .iter()
        .position(|&limb| limb != 0)
        .and_then(|index| Some(64 * index + limbs.get(index)?.trailing_zeros() as usize))
        .unwrap_or(0);
    let mut m = limb::scratch(w.nlimbs());
    limb::shr_public(&mut m, limbs, a);
    let m = Uint::from_limbs(&m);
    let mut w_minus_3 = w.clone();
    w_minus_3.sub_assign(&Uint::from_u64(3, 1));
    let (one, minus_one) = (modulus.one(), modulus.minus_one());
    let mut random = vec![0u8; 8 * w.nlimbs() + 8];
    'rounds: for _ in 0..ADVERSARIAL_ROUNDS {
        rng.fill_bytes(&mut random)?;
        let mut base = Uint::from_be_bytes(&random).rem(&w_minus_3);
        base.add_assign(&Uint::from_u64(2, 1));
        // Steps 4.3 to 4.6: z = base^m is 1 or -1, or one of z^2, ...,
        // z^(2^(a-1)) is -1; a 1 first shows a nontrivial root of 1.
        let mut z = modulus.pow(&modulus.to_residue(&base), &m);
        if bool::from(z.ct_eq(&one) | z.ct_eq(&minus_one)) {
            continue;
        }
        for _ in 1..a {
            z = modulus.square(&z);
            if bool::from(z.ct_eq(&minus_one)) {
                continue 'rounds;
            }
            if bool::from(z.ct_eq(&one)) {
                break;
            }
        }
        return Ok(false);
    }
    Ok(true)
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
///
/// With `w - 1 = m 2^a` and `m` odd, the exponent is `(w - 1) >> c` for
/// `c = a mod 4`, that is `m 2^tail` with `tail = a - c`.
struct Test {
    modulus: Modulus,
    /// `m 2^tail`.
    exponent: Zeroizing<Vec<u64>>,
    /// `a - c`, a multiple of 4, on the heap with the other secrets.
    tail: Uint,
    w_minus_3: Uint,
    one: Residue,
    minus_one: Residue,
}

impl Test {
    fn new(w: &Uint) -> Result<Self, Error> {
        let modulus = Modulus::new(w)?;
        let mut w_minus_3 = w.clone();
        w_minus_3.sub_assign(&Uint::from_u64(3, 1));
        let mut exponent = limb::widened(w.as_limbs(), w.nlimbs());
        if let Some(low) = exponent.first_mut() {
            *low ^= 1;
        }
        let a = limb::trailing_zeros(&exponent);
        let c = a & 3;
        limb::shr_secret(&mut exponent, c);
        Ok(Self {
            one: modulus.one(),
            minus_one: modulus.minus_one(),
            modulus,
            w_minus_3,
            exponent,
            tail: Uint::from_u64(a - c, 1),
        })
    }

    /// A base for step 4.2, uniform in `[2, w - 2]` to within `2^-64`: `len(w)
    /// + 64` random bits reduced modulo `w - 3`, plus 2, in Montgomery form.
    fn random_base(&self, rng: &mut impl Rng) -> Result<Residue, Error> {
        let mut random = Zeroizing::new(vec![0u8; 8 * self.w_minus_3.nlimbs() + 8]);
        rng.fill_bytes(&mut random)?;
        Ok(self.base(&random))
    }

    /// The base [`Test::random_base`] makes of the random bytes it draws.
    /// Not generic and out of line, so the constant-time scan
    /// (scripts/ct-scans/rsa-bignum.scan) roots it.
    #[inline(never)]
    fn base(&self, random: &[u8]) -> Residue {
        let mut base = Uint::from_be_bytes(random).rem(&self.w_minus_3);
        base.add_assign(&Uint::from_u64(2, 1));
        self.modulus.to_residue(&base)
    }

    /// One round, steps 4.3 to 4.6: whether `z = base^m` is 1, or one of
    /// `z, z^2, ..., z^(2^(a-1))` is `-1`.
    ///
    /// The round also compares `z^(2^i)` for `a <= i <= tail + 2` with `-1`,
    /// which the standard leaves out, because none of them can be `-1`.
    /// `z^(2^a) = base^(w-1)`. If `base^(2^i m)` were `-1` modulo `w` for
    /// some `i >= a`, the order of `base` modulo every prime `p` dividing `w`
    /// would have exactly `i + 1` factors of 2, so `2^(i+1)` would divide
    /// `p - 1`, every such `p` would be 1 modulo `2^(a+1)`, and so would
    /// `w`, against `2^a` being the largest power of two dividing `w - 1`.
    fn round(&self, base: &Residue) -> Choice {
        let tail = self.tail.as_limbs().first().copied().unwrap_or(0);
        let one = self.one.as_montgomery().as_limbs();
        let minus_one = self.minus_one.as_montgomery().as_limbs();
        let mut pass = Choice::from(0);
        // With t exponent bits left, the accumulator is z^(2^(tail - t)),
        // in the sequence once t <= tail.
        let z = self.modulus.pow_observed(base, &self.exponent, |t, acc| {
            let t = t as u64;
            let in_sequence = !limb::choice(limb::sbb(tail, t, 0).1);
            pass |= in_sequence & limb::eq(acc, minus_one);
            pass |= t.ct_eq(&tail) & limb::eq(acc, one);
        });
        // Indices tail + 1 and tail + 2, which reach a - 1 = tail + c - 1
        // for every c up to 3.
        let mut z = z;
        for _ in 1..=2 {
            z = self.modulus.square(&z);
            pass |= limb::eq(z.as_montgomery().as_limbs(), minus_one);
        }
        pass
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
/// iteration limits are those of steps 4.7 and 5.8, `5 nlen` for the first
/// prime and `10 nlen` for the second, with `nlen = 2 bits`. Every
/// candidate counts toward them, including one that step 5.5 rejects as too
/// close to the first prime, which the standard does not count; a random
/// candidate is that close with probability near `2^-99`.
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
    let mut bytes = Zeroizing::new(vec![0u8; 8 * width]);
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
            return Ok(candidate);
        }
    }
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
    ///
    /// Each prime's sum of products is reduced by one Barrett step, which
    /// leaves it in `[0, 2 s)`. A multiple `k s` of the prime, the sum being
    /// positive for any `w` above zero, is always left at `s`: the
    /// multiplier is below `2^64 / s`, so the quotient estimate is `k - 1`.
    /// The test is the borrow out of `(left ^ s) - 1`, gathered with the
    /// others in one word, which makes one [`Choice`] for every prime at
    /// once.
    fn has_small_factor(&self, w: &Uint) -> Choice {
        let mut halves = Zeroizing::new(vec![0u32; self.halves]);
        let (pairs, _) = halves.as_chunks_mut::<2>();
        for (pair, &limb) in pairs.iter_mut().zip(w.as_limbs()) {
            pair[0] = limb as u32;
            pair[1] = (limb >> 32) as u32;
        }
        let mut divides = 0u64;
        for ((powers, &prime), &multiplier) in self
            .powers
            .chunks_exact(self.halves)
            .zip(&SMALL_PRIMES)
            .zip(&BARRETT_MULTIPLIERS)
        {
            // Each term is below 2^32 * 2^12, so the sum of up to 2^19 terms
            // fits a word.
            let sum = powers
                .iter()
                .zip(halves.iter())
                .fold(0u64, |acc, (&p, &h)| acc + u64::from(p) * u64::from(h));
            let prime = u64::from(prime);
            let left = barrett(sum, prime, multiplier);
            divides |= limb::sbb(left ^ prime, 1, 0).1;
        }
        limb::choice(divides)
    }
}

/// `floor((2^64 - 1) / s)` for each small prime `s`, Barrett's multiplier.
static BARRETT_MULTIPLIERS: [u64; SMALL_PRIME_COUNT] = barrett_multipliers();

const fn barrett_multipliers() -> [u64; SMALL_PRIME_COUNT] {
    let mut out = [0u64; SMALL_PRIME_COUNT];
    let mut i = 0;
    while i < SMALL_PRIME_COUNT {
        out[i] = u64::MAX / SMALL_PRIMES[i] as u64;
        i += 1;
    }
    out
}

/// `x` less a multiple of `s`, in `[0, 2 s)`, for `2 < s < 2^32` and its
/// `multiplier`, `floor((2^64 - 1) / s)`: one Barrett step, whose quotient
/// estimate is at most one below `floor(x / s)`.
fn barrett(x: u64, s: u64, multiplier: u64) -> u64 {
    let q = ((u128::from(x) * u128::from(multiplier)) >> 64) as u64;
    x - q * s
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
    fn barrett_leaves_the_hardware_remainder_or_it_plus_s() {
        for (x, s) in [
            (u64::MAX, 3u64),
            (1 << 63, 4093),
            (123_456_789, 17),
            (4092, 4093),
            (4093, 4093),
            (2 * 4093 - 1, 4093),
            (3 * 4093, 4093),
        ] {
            let left = barrett(x, s, u64::MAX / s);
            assert!(left < 2 * s && left % s == x % s, "{x} mod {s}: {left}");
        }
    }

    /// The sieve agrees with division by every small prime, for random
    /// candidates and for a multiple of each prime, at the widths of RSA's
    /// primes, and the Barrett step leaves each multiple at its prime.
    #[test]
    fn the_sieve_finds_a_small_factor_exactly_when_one_divides() {
        let mut state = 0x5eed_5eed_5eed_5eedu64;
        let mut word = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for limbs in [16, 24, 32] {
            let sieve = Sieve::new(limbs);
            let check = |w: &Uint| {
                let expected = SMALL_PRIMES
                    .iter()
                    .any(|&s| bool::from(w.rem(&Uint::from_u64(u64::from(s), 1)).is_zero()));
                assert_eq!(bool::from(sieve.has_small_factor(w)), expected, "{w:?}");
            };
            for _ in 0..40 {
                let limbs: Vec<u64> = (0..limbs).map(|_| word() | 1 << 63).collect();
                check(&Uint::from_limbs(&limbs));
            }
            for &s in SMALL_PRIMES.iter().step_by(7) {
                let k: Vec<u64> = (0..limbs).map(|_| word() >> 13).collect();
                let w = Uint::from_limbs(&k).mul(&Uint::from_u64(u64::from(s), 1));
                let w = w.resize(limbs).unwrap_or_else(|err| panic!("{err}"));
                check(&w);
                let sum = sieve
                    .powers
                    .chunks_exact(sieve.halves)
                    .zip(&SMALL_PRIMES)
                    .find(|&(_, &prime)| prime == s)
                    .map(|(powers, _)| {
                        let halves = w
                            .as_limbs()
                            .iter()
                            .flat_map(|&l| [l as u32, (l >> 32) as u32]);
                        powers
                            .iter()
                            .zip(halves)
                            .fold(0u64, |acc, (&p, h)| acc + u64::from(p) * u64::from(h))
                    })
                    .unwrap_or(0);
                assert_eq!(
                    barrett(sum, u64::from(s), u64::MAX / u64::from(s)),
                    u64::from(s),
                    "a multiple of {s} is left at {s}"
                );
            }
        }
    }

    #[test]
    fn sieve_finds_a_factor_of_a_product_with_a_small_prime() {
        let w = Uint::from_u64(4093 * 1_000_003, 2);
        assert!(bool::from(Sieve::new(2).has_small_factor(&w)));
    }

    #[test]
    fn mersenne_prime_2_127_minus_1_is_prime() {
        let w = Uint::from_limbs(&[u64::MAX, u64::MAX >> 1]);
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

    /// The variable-time test agrees with the constant-time one on primes,
    /// on composites with and without a small factor (3825123056546413051 =
    /// 149491 * 747451 * 34233211 passes Miller-Rabin to every prime base up
    /// to 23; 527519713969 = 4447 * 8893 * 13339 is a Carmichael number
    /// whose factors less 1 hold fewer factors of 2 than it does less 1, so
    /// that every base prime to it reaches 1 before the last squaring, and
    /// a base shows it composite only by reaching 1 without -1), on every
    /// value below 2^12, and on random odd values of one to three limbs.
    #[test]
    fn the_variable_time_test_agrees_with_the_constant_time_one() -> Result<(), Error> {
        let vartime = |w: &Uint| is_probable_prime_vartime(w, &mut TestRng(11));
        let mut values = vec![
            Uint::from_limbs(&[u64::MAX, u64::MAX >> 1]),
            Uint::from_u64(3_215_031_751, 1),
            Uint::from_u64(7_340_033, 1),
            Uint::from_u64(65_537, 3),
            Uint::from_u64(3_825_123_056_546_413_051, 1),
            Uint::from_u64(527_519_713_969, 1),
            Uint::from_u64(4099 * 4111, 1),
        ];
        values.extend((0..1 << 12).map(|w| Uint::from_u64(w, 1)));
        let mut rng = TestRng(13);
        for width in 1..=3 {
            for _ in 0..200 {
                let mut bytes = vec![0u8; 8 * width];
                rng.fill_bytes(&mut bytes)?;
                if let Some(low) = bytes.last_mut() {
                    *low |= 1;
                }
                values.push(Uint::from_be_bytes(&bytes));
            }
        }
        let mut primes = 0;
        for w in &values {
            let expected = probable(w);
            assert_eq!(vartime(w)?, expected, "{:?}", w.as_limbs());
            primes += usize::from(expected);
        }
        assert_eq!((values.len(), primes), (4703, 579));
        Ok(())
    }

    #[test]
    fn miller_rabin_accepts_5() {
        assert!(miller_rabin(&Uint::from_u64(5, 1), 8, &mut TestRng(1)).is_ok_and(bool::from));
    }

    #[test]
    fn rsa_rounds_follow_fips_186_5_table_b1() {
        assert_eq!(
            [1023, 1024, 1535, 1536, 2048, 4096].map(rsa_rounds),
            [ADVERSARIAL_ROUNDS, 5, 5, 4, 4, 4]
        );
    }

    fn pow_mod(base: u64, mut exp: u64, m: u64) -> u64 {
        let (mut acc, mut base) = (1u128, u128::from(base));
        let m = u128::from(m);
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc * base % m;
            }
            base = base * base % m;
            exp >>= 1;
        }
        acc as u64
    }

    /// Steps 4.3 to 4.6 of B.3.1 for odd `w > 3`, on machine words.
    fn reference_round(w: u64, base: u64) -> bool {
        let a = (w - 1).trailing_zeros();
        let mut z = pow_mod(base, (w - 1) >> a, w);
        if z == 1 || z == w - 1 {
            return true;
        }
        for _ in 1..a {
            z = pow_mod(z, 2, w);
            if z == w - 1 {
                return true;
            }
        }
        false
    }

    #[test]
    fn a_round_matches_the_standard_for_every_base_of_small_odd_values() -> Result<(), Error> {
        // Odd w up to 2^10 + 1 covers every a mod 4 and a up to 10, and the
        // wide representation covers exponents longer than one window.
        for w in (5u64..=1025).step_by(2) {
            for width in [1, 2] {
                let test = Test::new(&Uint::from_u64(w, width))?;
                for base in 2..=w - 2 {
                    let residue = test.modulus.to_residue(&Uint::from_u64(base, width));
                    assert_eq!(
                        bool::from(test.round(&residue)),
                        reference_round(w, base),
                        "w = {w}, base = {base}, width {width}"
                    );
                }
            }
        }
        Ok(())
    }

    /// Hands out `candidate` for every draw of its width and `TestRng`
    /// bytes for every other draw.
    struct ReplayRng {
        candidate: Vec<u8>,
        other: TestRng,
    }

    impl Rng for ReplayRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            if dest.len() == self.candidate.len() {
                dest.copy_from_slice(&self.candidate);
                Ok(())
            } else {
                self.other.fill_bytes(dest)
            }
        }
    }

    #[test]
    fn the_second_prime_is_never_the_first() -> Result<(), Error> {
        let e = Uint::from_u64(65_537, 1);
        let p = generate_rsa_prime(128, &e, None, &mut TestRng(5))?;
        let mut replay = ReplayRng {
            candidate: p.to_be_bytes(16)?,
            other: TestRng(9),
        };
        assert_eq!(
            generate_rsa_prime(128, &e, None, &mut replay).map(|q| q == p),
            Ok(true)
        );
        assert_eq!(
            generate_rsa_prime(128, &e, Some(&p), &mut replay).map(|_| ()),
            Err(Error::PrimeNotFound)
        );
        Ok(())
    }

    #[test]
    fn generate_rsa_prime_sets_the_top_two_bits() {
        let e = Uint::from_u64(65_537, 1);
        let p =
            generate_rsa_prime(256, &e, None, &mut TestRng(3)).unwrap_or_else(|_| Uint::zero(4));
        assert_eq!(p.as_limbs()[3] >> 62, 3);
    }
}
