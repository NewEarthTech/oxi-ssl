//! Safe-prime parameter generation, as `openssl dhparam NUMBITS` and
//! `genpkey -genparam -algorithm DH` make PKCS #3 parameters: a random
//! prime `p` of the given length whose `q = (p - 1) / 2` is prime too, with
//! `p` in the residue class that makes the generator a quadratic residue,
//! so that it spans the subgroup of order `q`.
//!
//! Each start is drawn at random, with its top bit set, and moved into the
//! generator's class; the search then strikes out, from the next
//! [`WINDOW`] candidates of the class, every one whose `p` or `q` an odd
//! prime below [`SIEVE_BOUND`] divides, at the cost of one remainder of the
//! start for each prime, so that such a candidate costs no exponentiation.
//! A survivor must pass a Fermat test to base 2 for `q` and for `p`, which
//! squares and doubles but multiplies nothing, then [`ADVERSARIAL_ROUNDS`]
//! rounds of Miller-Rabin for `q`.
//! Given a prime `q`, the Fermat test for `p = 2 q + 1` proves `p` prime by
//! Pocklington's criterion (`q > sqrt(p)`, and `gcd(2^2 - 1, p) = 1` since
//! `p` is 2 modulo 3), so `p` takes no further rounds.
//!
//! The parameters are public, so everything here runs in variable time.
//!
//! [`ADVERSARIAL_ROUNDS`]: oxi_ssl_bignum::prime::ADVERSARIAL_ROUNDS

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_bignum::prime::is_probable_prime_vartime;
use oxi_ssl_bignum::{Modulus, Uint};
use oxi_ssl_rand::Rng;
use subtle::ConstantTimeEq;

use super::params::{halve, minus_one};
use super::{Error, MAX_MODULUS_BITS, MIN_MODULUS_BITS, Params};

/// The sieve uses the odd primes below this bound. Each doubling of it
/// leaves about a tenth fewer candidates to test, for a remainder of the
/// start by each new prime in every window; of 2^16 to 2^22, 2^22 took the
/// least time at 2048 bits, and it adds about 0.05 s of setup to a
/// generation of any size.
const SIEVE_BOUND: u32 = 1 << 22;

/// How many candidates of the class one start covers before a new one is
/// drawn.
const WINDOW: usize = 1 << 16;

/// The residue class `p` is taken from for each generator: `p = rem mod
/// add`. For 2, `p = 7 mod 8` makes 2 a quadratic residue; for 3, `p = 11
/// mod 12`; for 5, `p = 59 mod 60`; each class also keeps 3 and 5 from
/// dividing `p` or `q`. Any other generator from 4 up takes 3's class, in
/// which it need not span the subgroup of order `q`. These are the classes
/// OpenSSL 4.1.1's parameters fall in (docs/research/genpkey-params.md),
/// and it refuses a generator below 2.
fn class(generator: u32) -> Option<(u32, u32)> {
    match generator {
        0 | 1 => None,
        2 => Some((24, 23)),
        5 => Some((60, 59)),
        _ => Some((12, 11)),
    }
}

/// The privateValueLength OpenSSL writes with the safe-prime parameters it
/// generates, by the shortest modulus that takes it: twice the security
/// strength of the modulus rounded up to a multiple of 25 bits, as RFC
/// 7919's groups recommend (225 bits for 2048, 400 for 8192), with the
/// strength NIST's estimate for a modulus of that length rounded to a
/// multiple of 8 bits, as OpenSSL 4.1.1 computes it. Each row is where
/// 4.1.1's own figure steps: found to 2671 bits by generating parameters on
/// each side of each step, and at every length by the strength 4.1.1
/// reports for a key of that length, which agrees with every length
/// generated (docs/research/kdf-mac-gaps.md).
const PRIVATE_BITS: [(usize, u32); 14] = [
    (MIN_MODULUS_BITS, 125),
    (566, 150),
    (920, 175),
    (1137, 200),
    (1657, 225),
    (2301, 250),
    (2671, 275),
    (3514, 300),
    (3991, 325),
    (5054, 350),
    (5642, 375),
    (6947, 400),
    (8418, 425),
    (9216, 450),
];

/// The private-key length, in bits, that OpenSSL records with the
/// safe-prime parameters of a `bits`-bit modulus it generates, as their
/// privateValueLength: twice the modulus's estimated strength, rounded up
/// to a multiple of 25 bits, as OpenSSL 4.1.1 records it (125 bits at 512,
/// 225 at 2048, 400 at 8192).
pub fn generated_private_bits(bits: usize) -> u32 {
    PRIVATE_BITS
        .iter()
        .rev()
        .find(|&&(from, _)| bits >= from)
        .map_or(PRIVATE_BITS[0].1, |&(_, private_bits)| private_bits)
}

impl Params {
    /// New PKCS #3 parameters: a random safe prime `p` of exactly `bits`
    /// bits with the generator `generator`, 2 or more, and no `q` written.
    /// 2, 3, and 5 span the subgroup of order `(p - 1) / 2`; another may
    /// not, as in OpenSSL's parameters.
    ///
    /// # Errors
    ///
    /// [`Error::ModulusTooSmall`] or [`Error::ModulusTooLarge`] for a length
    /// outside [`MIN_MODULUS_BITS`] to [`MAX_MODULUS_BITS`];
    /// [`Error::InvalidGenerator`] for a generator below 2; [`Error::Rng`]
    /// when the generator fails.
    pub fn generate_safe_prime(
        bits: usize,
        generator: u32,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        if bits < MIN_MODULUS_BITS {
            return Err(Error::ModulusTooSmall);
        }
        if bits > MAX_MODULUS_BITS {
            return Err(Error::ModulusTooLarge);
        }
        let (add, rem) = class(generator).ok_or(Error::InvalidGenerator)?;
        let sieve = Sieve::new(add);
        loop {
            let start = draw_start(bits, add, rem, rng)?;
            if let Some(p) = sieve.search(&start, bits, rng)? {
                let p = p
                    .to_be_bytes(bits.div_ceil(8))
                    .map_err(|_| Error::InvalidModulus)?;
                return Params::new(&p, &generator.to_be_bytes(), None);
            }
        }
    }
}

/// A random `bits`-bit number with its top bit set, moved down into the
/// class `rem mod add`; drawn again in the rare case that leaves it short.
fn draw_start(bits: usize, add: u32, rem: u32, rng: &mut impl Rng) -> Result<Uint, Error> {
    let mut bytes = vec![0u8; bits.div_ceil(8)];
    loop {
        rng.fill_bytes(&mut bytes)?;
        let spare = 8 * bytes.len() - bits;
        if let Some(top) = bytes.first_mut() {
            *top &= 0xff >> spare;
            *top |= 0x80 >> spare;
        }
        let mut start = Uint::from_be_bytes(&bytes);
        let offset = small_rem(&start, add);
        start.sub_assign(&Uint::from_u64(u64::from(offset), 1));
        start.add_assign(&Uint::from_u64(u64::from(rem), 1));
        if start.bits_vartime() == bits {
            return Ok(start);
        }
    }
}

/// `x mod m` for an `m` below 2^32, a 32-bit half of a limb at a time.
pub(super) fn small_rem(x: &Uint, m: u32) -> u32 {
    let m = u64::from(m);
    let rem = x.as_limbs().iter().rev().fold(0u64, |rem, &limb| {
        let high = ((rem << 32) | (limb >> 32)) % m;
        ((high << 32) | (limb & 0xffff_ffff)) % m
    });
    rem as u32
}

/// `a^-1 mod m` for a prime `m` that does not divide `a`: `a^(m - 2)`, by
/// Fermat's little theorem.
fn inverse(a: u32, m: u32) -> u32 {
    let modulus = u64::from(m);
    let (mut base, mut exp, mut acc) = (u64::from(a) % modulus, m - 2, 1u64);
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc * base % modulus;
        }
        base = base * base % modulus;
        exp >>= 1;
    }
    acc as u32
}

/// The odd primes the search sieves with, other than those dividing the
/// class's modulus `add`, each with the inverse of `add` modulo it.
struct Sieve {
    primes: Vec<(u32, u32)>,
    add: u32,
}

impl Sieve {
    fn new(add: u32) -> Self {
        let bound = SIEVE_BOUND as usize;
        let mut composite = vec![false; bound];
        let mut primes = Vec::new();
        for n in (3..bound).step_by(2) {
            if composite[n] {
                continue;
            }
            for multiple in (n.saturating_mul(n)..bound).step_by(2 * n) {
                composite[multiple] = true;
            }
            let prime = n as u32;
            if !add.is_multiple_of(prime) {
                primes.push((prime, inverse(add, prime)));
            }
        }
        Self { primes, add }
    }

    /// Which candidates `start + i add` of the window, `i` below
    /// [`WINDOW`], a sieving prime `s` rules out: those `s` divides, and
    /// those whose `q` it divides, which are 1 modulo `s`. The candidate is
    /// `r` modulo `s` at `i = (r - start) / add mod s`, and again every `s`
    /// steps after, so each prime costs one remainder and the steps it
    /// strikes.
    fn strike(&self, start: &Uint) -> Vec<bool> {
        let mut struck = vec![false; WINDOW];
        for &(prime, inverse) in &self.primes {
            let rem = small_rem(start, prime);
            for r in [0, 1] {
                let to = u64::from((prime + r - rem) % prime);
                let first = to * u64::from(inverse) % u64::from(prime);
                for slot in struck
                    .iter_mut()
                    .skip(first as usize)
                    .step_by(prime as usize)
                {
                    *slot = true;
                }
            }
        }
        struck
    }

    /// The first candidate of the window from `start` whose `p` and `q`
    /// are prime, or `None` when the window holds none or runs past
    /// `bits` bits.
    fn search(&self, start: &Uint, bits: usize, rng: &mut impl Rng) -> Result<Option<Uint>, Error> {
        // A limb more than `bits` needs, so a step past them cannot wrap.
        let mut p = start
            .resize(bits / 64 + 1)
            .unwrap_or_else(|_| start.clone());
        let mut at = 0;
        for (index, &struck) in (0u64..).zip(&self.strike(start)) {
            if struck {
                continue;
            }
            p.add_assign(&Uint::from_u64(u64::from(self.add) * (index - at), 1));
            at = index;
            if p.bits_vartime() > bits {
                return Ok(None);
            }
            if safe_prime(&p, rng)? {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }
}

/// Whether the sieved candidate `p` and its `q` are prime: Fermat tests to
/// base 2 for both, then Miller-Rabin for `q`, which with the test for `p`
/// proves `p` prime (Pocklington).
fn safe_prime(p: &Uint, rng: &mut impl Rng) -> Result<bool, Error> {
    let p = super::params::minimal(p);
    let q = halve(&minus_one(&p));
    if !fermat(&q)? || !fermat(&p)? {
        return Ok(false);
    }
    is_probable_prime_vartime(&q, rng).map_err(|err| match err {
        oxi_ssl_bignum::Error::Rng(err) => Error::Rng(err),
        _ => Error::InvalidModulus,
    })
}

/// Whether `2^(n - 1) = 1 mod n`, for an odd `n`.
pub(super) fn fermat(n: &Uint) -> Result<bool, Error> {
    let modulus = Modulus::new(n).map_err(|_| Error::InvalidModulus)?;
    let power = modulus.pow2_vartime(&minus_one(n));
    Ok(bool::from(power.ct_eq(&modulus.one())))
}

#[cfg(test)]
mod tests {
    use oxi_ssl_bignum::prime::is_probable_prime_vartime;
    use oxi_ssl_bignum::{Modulus, Uint};
    use subtle::ConstantTimeEq;

    use super::{Sieve, generated_private_bits, small_rem};
    use crate::dh::params::{halve, minus_one};
    use crate::dh::{Error, MAX_MODULUS_BITS, MIN_MODULUS_BITS, Params};

    struct TestRng(u64);

    impl oxi_ssl_rand::Rng for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
            for byte in dest {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *byte = (self.0 >> 32) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn generated_parameters_are_safe_primes_in_the_generator_class() {
        let mut rng = TestRng(0x5eed);
        for (bits, generator) in [(512, 2), (513, 3), (520, 5), (600, 2)] {
            let params = Params::generate_safe_prime(bits, generator, &mut rng).expect("found");
            assert_eq!(params.bits(), bits);
            assert_eq!(params.g(), [generator as u8]);
            assert_eq!(params.q(), None);
            let p = Uint::from_be_bytes(&params.p());
            // The classes OpenSSL 4.1.1's parameters fall in, by generator.
            let (add, rem) = match generator {
                2 => (24, 23),
                3 => (12, 11),
                _ => (60, 59),
            };
            assert_eq!(small_rem(&p, add), rem);
            // g is a quadratic residue, so it spans the subgroup of order q.
            let q = halve(&minus_one(&p));
            let modulus = Modulus::new(&p).expect("odd");
            let g = modulus.to_residue(&Uint::from_u64(u64::from(generator), p.nlimbs()));
            assert!(bool::from(
                modulus.pow_vartime(&g, &q).ct_eq(&modulus.one())
            ));
            assert_eq!(
                params.check(&mut rng),
                Ok(()),
                "{bits} bits, g = {generator}"
            );
            assert!(is_probable_prime_vartime(&p, &mut rng).expect("rng"));
        }
    }

    #[test]
    fn sizes_and_generators_outside_the_range_are_refused() {
        let mut rng = TestRng(1);
        assert_eq!(
            Params::generate_safe_prime(MIN_MODULUS_BITS - 1, 2, &mut rng),
            Err(Error::ModulusTooSmall)
        );
        assert_eq!(
            Params::generate_safe_prime(MAX_MODULUS_BITS + 1, 2, &mut rng),
            Err(Error::ModulusTooLarge)
        );
        for generator in [0, 1] {
            assert_eq!(
                Params::generate_safe_prime(512, generator, &mut rng),
                Err(Error::InvalidGenerator)
            );
        }
    }

    /// A generator other than 2, 3, and 5 takes 3's class, as OpenSSL's
    /// do, and need not span the subgroup of order `q`.
    #[test]
    fn other_generators_take_the_class_of_3() {
        let mut rng = TestRng(0x7777);
        for generator in [4, 7, 300] {
            let params = Params::generate_safe_prime(512, generator, &mut rng).expect("found");
            let p = Uint::from_be_bytes(&params.p());
            assert_eq!(small_rem(&p, 12), 11, "g = {generator}");
            assert_eq!(
                params.g(),
                generator.to_be_bytes()[2 + usize::from(generator < 256)..]
            );
            assert!(is_probable_prime_vartime(&halve(&minus_one(&p)), &mut rng).expect("rng"));
        }
    }

    #[test]
    fn small_remainders_match_the_bignum_remainder() {
        let x = Uint::from_be_bytes(&[0xfe; 70]);
        for m in [3u32, 24, 60, 32749, 1_048_573, 4_294_967_291] {
            let expected = x.rem(&Uint::from_u64(u64::from(m), 1));
            assert_eq!(u64::from(small_rem(&x, m)), expected.as_limbs()[0], "{m}");
        }
    }

    /// The window's sieve strikes out exactly the candidates `p` that a
    /// sieving prime divides, or whose `q` it divides, checked one
    /// candidate at a time over the start of a window, for each class.
    #[test]
    fn the_sieve_strikes_out_what_a_small_prime_divides() {
        for (add, rem) in [(24u32, 23u32), (12, 11), (60, 59)] {
            let sieve = Sieve::new(add);
            assert!(
                sieve
                    .primes
                    .iter()
                    .all(|&(prime, _)| prime % 2 == 1 && add % prime != 0)
            );
            assert!(
                sieve
                    .primes
                    .iter()
                    .all(|&(prime, inverse)| u64::from(add) * u64::from(inverse)
                        % u64::from(prime)
                        == 1)
            );
            let start = 0x8f3c_51a7_2d40_e9b6u64 / u64::from(add) * u64::from(add) + u64::from(rem);
            let struck = sieve.strike(&Uint::from_u64(start, 1));
            for (index, &struck) in (0u64..1024).zip(&struck) {
                let p = u128::from(start) + u128::from(index) * u128::from(add);
                let divided = sieve.primes.iter().any(|&(prime, _)| {
                    let rem = p % u128::from(prime);
                    rem == 0 || rem == 1
                });
                assert_eq!(
                    struck, divided,
                    "candidate {index} of the class {rem} mod {add}"
                );
            }
        }
    }

    /// The lengths OpenSSL 4.1.1 records on each side of each step: those
    /// to 2671 bits and at 3513, 3514, 3990 and 4096 bits from parameters
    /// it generated, the rest from the strength it reports for a key of
    /// each length; and RFC 7919's recommended lengths at its groups'
    /// sizes.
    #[test]
    fn private_lengths_step_where_openssl_steps() {
        for (bits, expected) in [
            (512, 125),
            (565, 125),
            (566, 150),
            (919, 150),
            (920, 175),
            (1136, 175),
            (1137, 200),
            (1656, 200),
            (1657, 225),
            (2048, 225),
            (2300, 225),
            (2301, 250),
            (2670, 250),
            (2671, 275),
            (3072, 275),
            (3513, 275),
            (3514, 300),
            (3990, 300),
            (3991, 325),
            (4096, 325),
            (5053, 325),
            (5054, 350),
            (5641, 350),
            (5642, 375),
            (6144, 375),
            (6946, 375),
            (6947, 400),
            (8192, 400),
            (8417, 400),
            (8418, 425),
            (9215, 425),
            (9216, 450),
            (10_000, 450),
        ] {
            assert_eq!(generated_private_bits(bits), expected, "{bits} bits");
        }
    }
}
