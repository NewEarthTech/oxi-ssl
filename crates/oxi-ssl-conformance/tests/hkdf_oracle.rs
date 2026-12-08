//! Differential tests for HKDF against every oracle's `openssl kdf -binary
//! ... HKDF`, in all three of its modes, for every fixed-length hash the
//! hash crate has.
//!
//! For each hash: the one-shot derivation and expand alone at six output
//! lengths from 1 byte to 255 hash lengths, extract alone, and one byte past
//! the limit for the derivation and for expand alone, which both sides must
//! refuse. SHAKE must be refused by both.
//! Inputs come from a fixed-seed generator, so a failure reproduces. Each
//! test skips, saying so on stderr, when there is no oracle.

#![forbid(unsafe_code)]

use oxi_ssl::hash::{Algorithm, Error, hkdf};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

/// The longest `info` the oracle takes (EVP_KDF-HKDF(7)).
const MAX_ORACLE_INFO_LEN: usize = 1024;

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

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// What `openssl kdf` wrote, or `None` when it failed.
fn oracle_hkdf(
    oracle: &Oracle,
    algorithm: Algorithm,
    mode: &str,
    options: &[(&str, &[u8])],
    len: usize,
) -> Option<Vec<u8>> {
    let mut command = oracle.command();
    command.args(["kdf", "-binary", "-keylen", &len.to_string()]);
    command.args(["-kdfopt", &format!("digest:{}", algorithm.name())]);
    command.args(["-kdfopt", &format!("mode:{mode}")]);
    for (name, value) in options {
        command.args(["-kdfopt", &format!("hex{name}:{}", to_hex(value))]);
    }
    let output = command
        .arg("HKDF")
        .output_in_time()
        .expect("run the oracle");
    output.status.success().then_some(output.stdout)
}

/// Every mode and length for one hash against one oracle; returns the runs.
fn compare(oracle: &Oracle, algorithm: Algorithm, rng: &mut TestRng) -> usize {
    let at = format!("{}: {}", oracle.version, algorithm.name());
    let hash_len = algorithm.output_len();
    let max = 255 * hash_len;
    let (ikm_len, salt_len) = (1 + rng.below(200), rng.below(200));
    let info_len = rng.below(MAX_ORACLE_INFO_LEN + 1);
    let (ikm, salt, info) = (rng.bytes(ikm_len), rng.bytes(salt_len), rng.bytes(info_len));
    let mut runs = 0;

    let mut prk = vec![0u8; hash_len];
    hkdf::extract_dyn(algorithm, &salt, &ikm, &mut prk).expect("fixed-length hash");
    let expected = oracle_hkdf(
        oracle,
        algorithm,
        "EXTRACT_ONLY",
        &[("key", &ikm), ("salt", &salt)],
        hash_len,
    );
    assert_eq!(Some(prk), expected, "{at}: extract");
    runs += 1;

    let short_prk = rng.bytes(7);
    for len in [
        1,
        hash_len - 1,
        hash_len,
        hash_len + 1,
        2 * hash_len + 3,
        max,
    ] {
        let mut okm = vec![0u8; len];
        hkdf::derive_dyn(algorithm, &salt, &ikm, &info, &mut okm).expect("within the limit");
        let expected = oracle_hkdf(
            oracle,
            algorithm,
            "EXTRACT_AND_EXPAND",
            &[("key", &ikm), ("salt", &salt), ("info", &info)],
            len,
        );
        assert_eq!(Some(okm), expected, "{at}: derive {len} bytes");

        let mut okm = vec![0u8; len];
        hkdf::expand_dyn(algorithm, &short_prk, &info, &mut okm).expect("within the limit");
        let expected = oracle_hkdf(
            oracle,
            algorithm,
            "EXPAND_ONLY",
            &[("key", &short_prk), ("info", &info)],
            len,
        );
        assert_eq!(Some(okm), expected, "{at}: expand {len} bytes");
        runs += 2;
    }

    let mut okm = vec![0u8; max + 1];
    assert_eq!(
        hkdf::derive_dyn(algorithm, &salt, &ikm, &info, &mut okm),
        Err(Error::OutputTooLong),
        "{at}"
    );
    let expected = oracle_hkdf(
        oracle,
        algorithm,
        "EXTRACT_AND_EXPAND",
        &[("key", &ikm), ("salt", &salt), ("info", &info)],
        max + 1,
    );
    assert_eq!(expected, None, "{at}: the oracle took {} bytes", max + 1);

    let mut okm = vec![0u8; max + 1];
    assert_eq!(
        hkdf::expand_dyn(algorithm, &short_prk, &info, &mut okm),
        Err(Error::OutputTooLong),
        "{at}: expand"
    );
    assert!(okm.iter().all(|&b| b == 0), "{at}: expand wrote on error");
    let expected = oracle_hkdf(
        oracle,
        algorithm,
        "EXPAND_ONLY",
        &[("key", &short_prk), ("info", &info)],
        max + 1,
    );
    assert_eq!(
        expected,
        None,
        "{at}: the oracle expanded {} bytes",
        max + 1
    );
    runs + 2
}

#[test]
fn hkdf_matches_the_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(0x4b0f);
        let mut hashes = 0;
        let mut runs = 0;
        for &algorithm in Algorithm::ALL {
            if algorithm.is_xof() {
                let mut okm = [0u8; 16];
                assert_eq!(
                    hkdf::derive_dyn(algorithm, b"s", b"k", b"i", &mut okm),
                    Err(Error::NotFixedLength)
                );
                let expected = oracle_hkdf(
                    oracle,
                    algorithm,
                    "EXTRACT_AND_EXPAND",
                    &[("key", b"k"), ("salt", b"s"), ("info", b"i")],
                    16,
                );
                assert_eq!(expected, None, "{}: {}", oracle.version, algorithm.name());
            } else {
                runs += compare(oracle, algorithm, &mut rng);
                hashes += 1;
            }
        }
        assert_eq!(hashes, FIXED_LENGTH_HASHES);
        eprintln!(
            "{}: {runs} HKDF runs over {hashes} hashes match",
            oracle.version
        );
    }
}
