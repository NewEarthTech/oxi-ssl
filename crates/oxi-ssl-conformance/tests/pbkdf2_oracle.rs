//! Differential tests for PBKDF2 against every oracle's `openssl kdf -binary
//! ... PBKDF2`, for every fixed-length hash the hash crate has.
//!
//! For each hash: 1, 2, and 1000 iterations at four key lengths (one byte,
//! one hash length, one byte more, and a partial fourth block), with
//! passwords from empty to longer than any hash block, so HMAC hashes some
//! of them first. Zero iterations and SHAKE must be refused by both sides.
//! Inputs come from a fixed-seed generator, so a failure reproduces. Each
//! test skips, saying so on stderr, when there is no oracle.

#![forbid(unsafe_code)]

use oxi_ssl::hash::{Algorithm, Error, pbkdf2};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

const ITERATIONS: [u32; 3] = [1, 2, 1000];

/// Hashes checked: every fixed-length [`Algorithm`].
const FIXED_LENGTH_HASHES: usize = 21;

/// splitmix64, for deterministic inputs.
struct TestRng(u64);

impl TestRng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// What `openssl kdf` wrote, or `None` when it failed.
fn oracle_pbkdf2(
    oracle: &Oracle,
    algorithm: Algorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    len: usize,
) -> Option<Vec<u8>> {
    let output = oracle
        .command()
        .args(["kdf", "-binary", "-keylen", &len.to_string()])
        .args(["-kdfopt", &format!("digest:{}", algorithm.name())])
        .args(["-kdfopt", &format!("hexpass:{}", to_hex(password))])
        .args(["-kdfopt", &format!("hexsalt:{}", to_hex(salt))])
        .args(["-kdfopt", &format!("iter:{iterations}")])
        .arg("PBKDF2")
        .output_in_time()
        .expect("run the oracle");
    output.status.success().then_some(output.stdout)
}

/// Every iteration count and key length for one hash; returns the runs.
fn compare(oracle: &Oracle, algorithm: Algorithm, rng: &mut TestRng) -> usize {
    let hash_len = algorithm.output_len();
    let mut runs = 0;
    for (round, iterations) in ITERATIONS.into_iter().enumerate() {
        // Empty, short, and longer than the largest block (144 bytes, for
        // SHA3-224).
        let password = rng.bytes([0, 11, 150][round]);
        let salt = rng.bytes([0, 16, 40][round]);
        for len in [1, hash_len, hash_len + 1, 3 * hash_len + 5] {
            let at = format!(
                "{}: {}, {iterations} iterations, {}-byte password, {len}-byte key",
                oracle.version,
                algorithm.name(),
                password.len()
            );
            let mut key = vec![0u8; len];
            pbkdf2::derive_dyn(algorithm, &password, &salt, iterations, &mut key)
                .unwrap_or_else(|e| panic!("{at}: {e}"));
            let expected = oracle_pbkdf2(oracle, algorithm, &password, &salt, iterations, len);
            assert_eq!(Some(key), expected, "{at}");
            runs += 1;
        }
    }
    runs
}

#[test]
fn pbkdf2_matches_the_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(0x9bdf2);
        let mut hashes = 0;
        let mut runs = 0;
        for &algorithm in Algorithm::ALL {
            let mut key = [0u8; 16];
            if algorithm.is_xof() {
                assert_eq!(
                    pbkdf2::derive_dyn(algorithm, b"p", b"s", 1, &mut key),
                    Err(Error::NotFixedLength)
                );
                let expected = oracle_pbkdf2(oracle, algorithm, b"p", b"s", 1, 16);
                assert_eq!(expected, None, "{}: {}", oracle.version, algorithm.name());
                continue;
            }
            assert_eq!(
                pbkdf2::derive_dyn(algorithm, b"p", b"s", 0, &mut key),
                Err(Error::ZeroIterations)
            );
            let expected = oracle_pbkdf2(oracle, algorithm, b"p", b"s", 0, 16);
            assert_eq!(expected, None, "{}: zero iterations", oracle.version);
            runs += compare(oracle, algorithm, &mut rng);
            hashes += 1;
        }
        assert_eq!(hashes, FIXED_LENGTH_HASHES);
        eprintln!(
            "{}: {runs} PBKDF2 runs over {hashes} hashes match",
            oracle.version
        );
    }
}
