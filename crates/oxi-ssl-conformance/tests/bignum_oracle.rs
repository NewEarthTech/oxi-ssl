//! Differential tests for oxi-ssl-bignum's primes against `openssl prime`:
//! primes from `prime::generate_rsa_prime` must be prime to the oracle, and
//! `prime::is_probable_prime` must agree with it on random odd values. Every
//! test skips, saying so on stderr, when no oracle is installed.

#![forbid(unsafe_code)]

use std::process::Stdio;

use oxi_ssl::bignum::{Uint, prime};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

fn oracles_or_skip(test: &str) -> Vec<Oracle> {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    found
}

/// SplitMix64, for reproducible candidates. Not a secure generator.
struct TestRng(u64);

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        for chunk in dest.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_be_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

fn hex_of(value: &Uint) -> String {
    let bytes = value
        .to_be_bytes(8 * value.nlimbs())
        .unwrap_or_else(|err| panic!("{err}"));
    let digits = to_hex(&bytes);
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".into()
    } else {
        trimmed.into()
    }
}

/// Whether `openssl prime` calls the value prime.
fn oracle_says_prime(oracle: &Oracle, value: &Uint) -> bool {
    let out = oracle
        .command()
        .args(["prime", "-hex", &hex_of(value)])
        .stdin(Stdio::null())
        .output_in_time()
        .expect("oracle runs");
    assert!(
        out.status.success(),
        "{}: {}",
        oracle.version,
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    match text.trim_end() {
        line if line.ends_with(") is prime") => true,
        line if line.ends_with(") is not prime") => false,
        line => panic!("{}: unexpected output {line}", oracle.version),
    }
}

#[test]
fn generated_rsa_primes_are_prime_to_the_oracle() {
    let mut rng = TestRng(20);
    let e = Uint::from_u64(65537, 1);
    let mut primes = Vec::new();
    for bits in [101, 256, 512, 1024, 1536, 2048] {
        let first = prime::generate_rsa_prime(bits, &e, None, &mut rng).expect("first prime");
        let second =
            prime::generate_rsa_prime(bits, &e, Some(&first), &mut rng).expect("second prime");
        for value in [&first, &second] {
            assert_eq!(value.bits_vartime(), bits);
        }
        primes.extend([first, second]);
    }
    for oracle in oracles_or_skip("generated_rsa_primes_are_prime_to_the_oracle") {
        for value in &primes {
            assert!(
                oracle_says_prime(&oracle, value),
                "{}: {}",
                oracle.version,
                hex_of(value)
            );
        }
    }
}

#[test]
fn primality_agrees_with_the_oracle_on_random_odd_values() {
    let mut rng = TestRng(21);
    // Small widths so that some candidates are prime by chance: about 2 in
    // ln(2^64) of odd 64-bit values are.
    let mut cases = Vec::new();
    for limbs in [1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 4] {
        for _ in 0..12 {
            let mut bytes = vec![0u8; 8 * limbs];
            rng.fill_bytes(&mut bytes).expect("rng");
            if let Some(last) = bytes.last_mut() {
                *last |= 1;
            }
            cases.push(Uint::from_be_bytes(&bytes));
        }
    }
    let ours: Vec<bool> = cases
        .iter()
        .map(|w| bool::from(prime::is_probable_prime(w, &mut rng).expect("test")))
        .collect();
    assert!(ours.iter().any(|&p| p) && ours.iter().any(|&p| !p));
    for oracle in oracles_or_skip("primality_agrees_with_the_oracle_on_random_odd_values") {
        for (value, &ours) in cases.iter().zip(&ours) {
            assert_eq!(
                ours,
                oracle_says_prime(&oracle, value),
                "{}: {}",
                oracle.version,
                hex_of(value)
            );
        }
    }
}
