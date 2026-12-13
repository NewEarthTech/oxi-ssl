//! `prime`: whether numbers are prime, or a new prime (openssl-prime(1)).
//!
//! A number to check is given in decimal, or in hex with `-hex`, digits
//! only, on the command line or one a line in the files `-in` names. A
//! line holds the hex digits it starts with, and the oracle reads it in
//! pieces of 4,097 bytes: a piece that fills the buffer without a newline
//! is too long, and the pieces after it are dropped while they fill the
//! buffer too, newline or not. Each number is tested with
//! [`is_probable_prime_vartime`], trial division and 64 rounds of
//! Miller-Rabin; `-checks` is read and ignored, as the oracle documents.
//!
//! `-generate` draws a random number of `-bits` bits with its top two bits
//! set and searches upward from it, by a sieve of small odd primes and a
//! Fermat test to base 2, for one that passes Miller-Rabin with the rounds
//! FIPS 186-5 Table B.1 gives a random candidate of its size (4 from 1,536
//! bits, 5 from 1,024, 64 below); with `-safe`, `(p - 1) / 2` must pass
//! too. A search that runs past `-bits` bits starts again from a new
//! number. The sieve takes the primes below 32,768, and for a safe prime of
//! more than [`SAFE_SIEVE_FROM`] bits those below 2^22, as `dhparam`'s
//! search does: a safe candidate is struck out when a sieve prime divides
//! `p` or `(p - 1) / 2`, so each prime the sieve adds saves about twice the
//! tests it saves an ordinary one. The number is printed, so it is public,
//! and every test on it is the variable-time one.
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take_all`]); the oracle fetches no algorithm here, so
//! `-provider base` and `-propquery` change nothing in either.

use std::io::{BufRead, BufReader, Read};

use oxi_ssl::bignum::prime::{is_probable_prime_vartime, miller_rabin, rsa_rounds};
use oxi_ssl::bignum::{Error, Modulus, Uint};
use oxi_ssl::rand::{Rng, SystemRng};
use subtle::ConstantTimeEq;

use super::params::{self, Providers};
use super::usage_error;
use crate::Io;
use crate::opts::{self, Entry, ParseError, Spec, Value};

pub(super) const SPEC: Spec = Spec {
    command: "prime",
    usage: "[options] [number...]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt("bits", Value::Positive, "Size of number in bits"),
        Entry::opt("checks", Value::Positive, "Number of checks"),
        Entry::flag(
            "hex",
            "Enables hex format for output from prime generation or input to primality checking",
        ),
        Entry::flag(
            "in",
            "Provide file names containing numbers for primality checking",
        ),
        Entry::Section("Output options"),
        Entry::flag("generate", "Generate a prime"),
        Entry::flag("safe", "When used with -generate, generate a safe prime"),
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
        Entry::Param(
            "number",
            "Number(s) to check for primality if not generating",
        ),
    ],
};

/// The widest prime the oracle tries to generate: 8,388,607 words of 64
/// bits. Past it, it fails at once.
const MAX_BITS: usize = 8_388_607 * 64;

/// A line of a number file fills the oracle's buffer at this many bytes.
const LINE_PIECE: usize = 4097;

/// Sieve primes are the odd primes below this bound; only candidates of
/// more bits than [`SIEVE_FROM`] are sieved, so no candidate is a sieve
/// prime itself, nor is half of one.
const SIEVE_LIMIT: usize = 1 << 15;
const SIEVE_FROM: usize = 17;

/// A safe prime of more than [`SAFE_SIEVE_FROM`] bits is sieved with the
/// odd primes below this bound, as `dhparam` sieves its candidates
/// (crates/oxi-ssl-pkey/src/dh/generate.rs). Building the list and taking
/// a candidate's remainder by each of its primes cost a few tens of
/// milliseconds, which the tests it saves repay from about 512 bits.
const SAFE_SIEVE_LIMIT: usize = 1 << 22;
const SAFE_SIEVE_FROM: usize = 511;

/// How far one search runs from its random start before drawing another.
const MAX_DELTA: u32 = 1 << 20;

/// Runs `prime`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut providers = Providers::default();
    if let Err(code) = providers.take_all(&SPEC, args, io) {
        return code;
    }
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => return usage_error(SPEC.command, &SPEC, &error, io),
    };
    let hex = parsed.flag("hex");
    if parsed.flag("generate") {
        if let Some(first) = parsed.params.first() {
            return usage_error(SPEC.command, &SPEC, &ParseError::Extra(first.to_vec()), io);
        }
        let bits = parsed
            .value("bits")
            .and_then(|bits| opts::integer(bits).ok())
            .and_then(|bits| usize::try_from(bits).ok())
            .unwrap_or(0);
        if bits == 0 {
            say!(io.stderr, "Specify the number of bits.");
            return 1;
        }
        // The base provider alone has no generator to draw from.
        let generated = if providers.has_default() {
            generate(bits, parsed.flag("safe"), &mut SystemRng)
        } else {
            Ok(None)
        };
        return match generated {
            Ok(Some(prime)) => {
                let text = if hex {
                    byte_hex(&prime)
                } else {
                    prime.to_decimal_vartime()
                };
                say!(io.stdout, text);
                0
            }
            Ok(None) | Err(_) => {
                say!(io.stderr, "Failed to generate prime.");
                1
            }
        };
    }
    if parsed.params.is_empty() {
        say!(io.stderr, "Missing number (s) to check");
        return usage_error(SPEC.command, &SPEC, &ParseError::Incomplete, io);
    }
    let radix = if hex { 16 } else { 10 };
    for param in &parsed.params {
        if parsed.flag("in") {
            check_file(param, radix, io);
        } else {
            check(param, radix, io);
        }
    }
    0
}

/// Checks each number of the file `path`, one a line.
fn check_file(path: &[u8], radix: u32, io: &mut Io<'_>) {
    let Ok(file) = std::fs::File::open(opts::path(path)) else {
        say!(io.stderr, "Error opening file ", path);
        return;
    };
    let mut reader = BufReader::new(file);
    loop {
        let line = match piece(&mut reader) {
            Ok(line) if line.is_empty() => return,
            Ok(line) => line,
            Err(_) => {
                say!(io.stderr, "Read error in ", path);
                return;
            }
        };
        if line.len() == LINE_PIECE && line.last() != Some(&b'\n') {
            say!(
                io.stderr,
                "Value in ",
                path,
                format!(" is over the maximum size ({} digits)", LINE_PIECE - 1)
            );
            while matches!(piece(&mut reader), Ok(dropped) if dropped.len() == LINE_PIECE) {}
            continue;
        }
        let digits = line
            .iter()
            .position(|byte| !byte.is_ascii_hexdigit())
            .unwrap_or(line.len());
        check(line.get(..digits).unwrap_or_default(), radix, io);
    }
}

/// At most [`LINE_PIECE`] bytes, ending at the first newline, cut at a NUL:
/// what `fgets` reads and C sees. Empty at the end of the file.
fn piece(reader: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    reader
        .take(LINE_PIECE as u64)
        .read_until(b'\n', &mut line)?;
    if let Some(nul) = line.iter().position(|&byte| byte == 0) {
        line.truncate(nul);
    }
    Ok(line)
}

/// Checks one number and prints the verdict, or says it does not parse.
fn check(text: &[u8], radix: u32, io: &mut Io<'_>) {
    let number = std::str::from_utf8(text)
        .ok()
        .filter(|text| text.chars().all(|c| c.is_digit(radix)))
        .and_then(|text| Uint::from_str_radix_vartime(text, radix).ok());
    let Some(number) = number else {
        say!(io.stderr, "Failed to process value (", text, ")");
        return;
    };
    let Ok(prime) = is_probable_prime_vartime(&number, &mut SystemRng) else {
        say!(io.stderr, "Failed to process value (", text, ")");
        return;
    };
    let verdict = if prime {
        ") is prime"
    } else {
        ") is not prime"
    };
    say!(io.stdout, upper_hex(&number), " (", text, verdict);
}

/// The value in upper-case hex without leading zeros, `0` for zero, as
/// the oracle prints a number.
fn upper_hex(value: &Uint) -> String {
    let bytes = value.to_be_bytes(8 * value.nlimbs()).unwrap_or_default();
    let text: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
    let trimmed = text.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

/// The value in upper-case hex, two digits a byte with no leading zero
/// byte, as the oracle prints a prime it generated.
fn byte_hex(value: &Uint) -> String {
    let digits = upper_hex(value);
    if digits.len() % 2 == 1 {
        format!("0{digits}")
    } else {
        digits
    }
}

/// A random prime of exactly `bits` bits with its top two bits set, safe
/// when `safe`. `None` where the oracle fails: fewer than 2 bits, a safe
/// prime of 2, 4, or 5 bits, which has none with those bits set, and more
/// than [`MAX_BITS`].
///
/// # Errors
///
/// [`Error::Rng`] when the generator fails.
fn generate(bits: usize, safe: bool, rng: &mut impl Rng) -> Result<Option<Uint>, Error> {
    if bits < 2 || (safe && bits < 6 && bits != 3) || bits > MAX_BITS {
        return Ok(None);
    }
    let limit = if safe && bits > SAFE_SIEVE_FROM {
        SAFE_SIEVE_LIMIT
    } else {
        SIEVE_LIMIT
    };
    let primes = sieve_primes(limit);
    let len = bits.div_ceil(8);
    let mut bytes = vec![0u8; len];
    loop {
        rng.fill_bytes(&mut bytes).map_err(Error::Rng)?;
        // Clear the bits above `bits`, then set the top two and the low
        // one, and the next for a safe prime, which is 3 mod 4.
        let excess = 8 * len - bits;
        if let Some(top) = bytes.first_mut() {
            *top &= 0xff >> excess;
        }
        set_bit(&mut bytes, bits - 1);
        set_bit(&mut bytes, bits - 2);
        set_bit(&mut bytes, 0);
        if safe {
            set_bit(&mut bytes, 1);
        }
        if let Some(prime) = search(&bytes, bits, safe, &primes, rng)? {
            return Ok(Some(prime));
        }
    }
}

/// Sets bit `index`, counted from the least significant, of big-endian
/// `bytes`.
fn set_bit(bytes: &mut [u8], index: usize) {
    let len = bytes.len();
    if let Some(byte) = len
        .checked_sub(1 + index / 8)
        .and_then(|place| bytes.get_mut(place))
    {
        *byte |= 1 << (index % 8);
    }
}

/// The first prime at or above `start` and below 2^`bits`, stepping by 2,
/// or by 4 for a safe prime, at most [`MAX_DELTA`] past `start`.
fn search(
    start: &[u8],
    bits: usize,
    safe: bool,
    primes: &[u32],
    rng: &mut impl Rng,
) -> Result<Option<Uint>, Error> {
    let step: u64 = if safe { 4 } else { 2 };
    let base = Uint::from_be_bytes(start);
    let sieved = bits > SIEVE_FROM;
    let steps = usize::try_from(u64::from(MAX_DELTA) / step).unwrap_or(0) + 1;
    let composite = if sieved {
        sieve(&base, step, safe, primes, steps)
    } else {
        Vec::new()
    };
    for k in 0..steps {
        if composite.get(k).copied().unwrap_or(false) {
            continue;
        }
        let mut candidate = base.resize(base.nlimbs() + 1)?;
        candidate.add_assign(&Uint::from_u64(k as u64 * step, 1));
        if candidate.bits_vartime() > bits {
            return Ok(None);
        }
        if is_prime(&candidate, safe, sieved, rng)? {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// Which of the `steps` candidates `start + k * step` a sieve prime
/// divides, or, for a safe prime, divides `(p - 1) / 2` of, which is when
/// `p` is 1 mod the prime. Each prime marks its multiples from the first
/// `k` it divides, so the sieve costs about `steps` times the sum of the
/// primes' reciprocals.
fn sieve(start: &Uint, step: u64, safe: bool, primes: &[u32], steps: usize) -> Vec<bool> {
    let mut composite = vec![false; steps];
    for &prime in primes {
        let modulus = u64::from(prime);
        let rest = small_rem(start, prime);
        // The inverse of 2 is (r + 1) / 2, so 4's is its square.
        let half = modulus.div_ceil(2);
        let inverse = if step == 2 {
            half
        } else {
            half * half % modulus
        };
        let targets: &[u64] = if safe { &[0, 1] } else { &[0] };
        for &target in targets {
            let first = (target + modulus - rest) % modulus * inverse % modulus;
            let mut k = usize::try_from(first).unwrap_or(usize::MAX);
            while let Some(flag) = composite.get_mut(k) {
                *flag = true;
                k += prime as usize;
            }
        }
    }
    composite
}

/// Whether `p` is prime, and `(p - 1) / 2` too when `safe`: a Fermat test
/// to base 2 on each first when they were sieved, then Miller-Rabin with
/// the rounds of FIPS 186-5 Table B.1 for a random candidate; unsieved
/// small values take the full test, exact below 2^16.
fn is_prime(p: &Uint, safe: bool, sieved: bool, rng: &mut impl Rng) -> Result<bool, Error> {
    let q = if safe { Some(half(p)) } else { None };
    if !sieved {
        if let Some(q) = &q
            && !is_probable_prime_vartime(q, rng)?
        {
            return Ok(false);
        }
        return is_probable_prime_vartime(p, rng);
    }
    if !fermat(p)? || q.as_ref().map(fermat).transpose()? == Some(false) {
        return Ok(false);
    }
    let rounds = rsa_rounds(p.bits_vartime());
    if let Some(q) = &q
        && !bool::from(miller_rabin(q, rounds, rng)?)
    {
        return Ok(false);
    }
    Ok(bool::from(miller_rabin(p, rounds, rng)?))
}

/// `(p - 1) / 2` of an odd `p`: `p` shifted right one bit.
fn half(p: &Uint) -> Uint {
    let bytes = p.to_be_bytes(8 * p.nlimbs()).unwrap_or_default();
    let mut carry = 0u8;
    let shifted: Vec<u8> = bytes
        .iter()
        .map(|&byte| {
            let out = carry << 7 | byte >> 1;
            carry = byte & 1;
            out
        })
        .collect();
    Uint::from_be_bytes(&shifted)
}

/// Whether 2^(n - 1) is 1 mod `n`, for an odd `n` of at least 3.
fn fermat(n: &Uint) -> Result<bool, Error> {
    let modulus = Modulus::new(n)?;
    let mut exponent = n.clone();
    exponent.sub_assign(&Uint::one(1));
    Ok(bool::from(
        modulus.pow2_vartime(&exponent).ct_eq(&modulus.one()),
    ))
}

/// `x mod m`, a 32-bit half of a limb at a time.
fn small_rem(x: &Uint, m: u32) -> u64 {
    let m = u64::from(m);
    x.as_limbs().iter().rev().fold(0, |rem, &limb| {
        let high = ((rem << 32) | (limb >> 32)) % m;
        ((high << 32) | (limb & 0xffff_ffff)) % m
    })
}

/// The odd primes below `limit`.
fn sieve_primes(limit: usize) -> Vec<u32> {
    let mut composite = vec![false; limit];
    let mut primes = Vec::new();
    for n in (3..limit).step_by(2) {
        if composite.get(n).copied().unwrap_or(true) {
            continue;
        }
        primes.push(n as u32);
        for multiple in (n.saturating_mul(n)..limit).step_by(2 * n) {
            if let Some(flag) = composite.get_mut(multiple) {
                *flag = true;
            }
        }
    }
    primes
}

#[cfg(test)]
mod tests {
    use oxi_ssl::bignum::Uint;
    use oxi_ssl::bignum::prime::is_probable_prime_vartime;
    use oxi_ssl::rand::SystemRng;

    use super::{generate, half, sieve, sieve_primes, small_rem, upper_hex};
    use crate::commands::testing::run;

    fn generated(bits: usize, safe: bool) -> Option<Uint> {
        generate(bits, safe, &mut SystemRng).unwrap_or_default()
    }

    fn is_prime(value: &Uint) -> bool {
        is_probable_prime_vartime(value, &mut SystemRng).unwrap_or(false)
    }

    #[test]
    fn generated_primes_have_their_bits_and_top_two_set() {
        for bits in (2..40).chain([64, 65, 127, 128, 200, 256, 512]) {
            for _ in 0..3 {
                let prime =
                    generated(bits, false).unwrap_or_else(|| panic!("no prime of {bits} bits"));
                assert_eq!(prime.bits_vartime(), bits);
                assert!(bool::from(prime.bit(bits - 2)), "{bits}");
                assert!(is_prime(&prime), "{bits}: {}", prime.to_decimal_vartime());
            }
        }
    }

    #[test]
    fn generated_safe_primes_are_safe() {
        for bits in [3, 6, 7, 8, 9, 12, 13, 16, 18, 20, 22, 23, 24, 64, 128, 256] {
            for _ in 0..3 {
                let prime =
                    generated(bits, true).unwrap_or_else(|| panic!("no safe prime of {bits} bits"));
                assert_eq!(prime.bits_vartime(), bits);
                assert!(bool::from(prime.bit(bits - 2)), "{bits}");
                assert!(is_prime(&prime) && is_prime(&half(&prime)), "{bits}");
            }
        }
    }

    #[test]
    fn sizes_the_oracle_refuses() {
        for (bits, safe) in [(1, false), (1, true), (2, true), (4, true), (5, true)] {
            assert!(generated(bits, safe).is_none(), "{bits} {safe}");
        }
        assert!(generated(super::MAX_BITS + 1, false).is_none());
        assert_eq!(
            run(&["prime", "-generate", "-bits", "2147483647"], b""),
            (1, String::new(), "Failed to generate prime.\n".into())
        );
    }

    #[test]
    fn the_smallest_sizes_have_one_answer() {
        let decimal =
            |bits: usize, safe: bool| generated(bits, safe).map(|p| p.to_decimal_vartime());
        assert_eq!(
            [
                decimal(2, false),
                decimal(3, false),
                decimal(4, false),
                decimal(3, true),
                decimal(6, true),
                decimal(7, true),
            ],
            ["3", "7", "13", "7", "59", "107"].map(|p| Some(p.to_string()))
        );
    }

    #[test]
    fn checks_print_upper_case_hex_and_the_value_given() {
        let (code, out, err) = run(&["prime", "11", "12", "0", "000011", "abc"], b"");
        assert_eq!(code, 0);
        assert_eq!(
            out,
            "B (11) is prime\nC (12) is not prime\n0 (0) is not prime\nB (000011) is prime\n"
        );
        assert_eq!(err, "Failed to process value (abc)\n");
        let (_, out, _) = run(&["prime", "-hex", "abcdefABCDEF", "0B"], b"");
        assert_eq!(
            out,
            "ABCDEFABCDEF (abcdefABCDEF) is not prime\nB (0B) is prime\n"
        );
    }

    #[test]
    fn the_sieve_holds_the_odd_primes_below_its_limit() {
        let primes = sieve_primes(super::SIEVE_LIMIT);
        assert_eq!(
            (primes.len(), primes.first(), primes.last()),
            (3511, Some(&3), Some(&32749))
        );
        let primes = sieve_primes(super::SAFE_SIEVE_LIMIT);
        assert_eq!(
            (primes.len(), primes.first(), primes.last()),
            (295_946, Some(&3), Some(&4_194_301))
        );
        assert_eq!(upper_hex(&Uint::zero(2)), "0");
        assert_eq!(super::byte_hex(&Uint::from_u64(13, 1)), "0D");
        assert_eq!(super::byte_hex(&Uint::from_u64(0xe9b9, 1)), "E9B9");
    }

    /// The sieve strikes out exactly the candidates that a sieve prime
    /// divides, or, for a safe prime, whose `(p - 1) / 2` it divides,
    /// checked one candidate at a time against division.
    #[test]
    fn the_sieve_strikes_out_what_a_small_prime_divides() {
        let primes = sieve_primes(1 << 12);
        let start = 0xc3a5_9e1d_7b40_2f13_u64 | 3;
        let wide = Uint::from_be_bytes(&[0xfe; 70]);
        for (step, safe) in [(2u64, false), (4, true)] {
            let struck = sieve(&Uint::from_u64(start, 1), step, safe, &primes, 2048);
            for (k, &struck) in (0u64..).zip(&struck) {
                let p = u128::from(start) + u128::from(k * step);
                let divided = primes.iter().any(|&prime| {
                    let rest = p % u128::from(prime);
                    rest == 0 || (safe && rest == 1)
                });
                assert_eq!(struck, divided, "candidate {k}, step {step}");
            }
        }
        for m in [3u32, 65_521, 4_194_301, u32::MAX] {
            let expected = wide.rem(&Uint::from_u64(u64::from(m), 1));
            assert_eq!(small_rem(&wide, m), expected.as_limbs()[0], "{m}");
        }
    }
}
