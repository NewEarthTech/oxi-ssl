//! Differential tests for AES: ECB encryption and decryption against every
//! oracle's `openssl enc -aes-<n>-ecb -K <hex> -nopad`.
//!
//! The keys and blocks come from a fixed-seed generator, so a failure
//! reproduces. Each test skips, saying so on stderr, when there is no oracle.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::Stdio;

use oxi_ssl::symm::{Aes, BLOCK_SIZE};
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

/// Keys per key size and direction.
const KEYS: usize = 8;

/// Blocks per key: not a multiple of four, so the last batch is short.
const BLOCKS: usize = 37;

/// splitmix64, for deterministic keys and blocks.
struct TestRng(u64);

impl TestRng {
    fn fill(&mut self, bytes: &mut [u8]) {
        for chunk in bytes.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
    }
}

/// Run `openssl enc` in ECB mode without padding on `input`.
fn oracle_ecb(oracle: &Oracle, key: &[u8], decrypt: bool, input: &[u8]) -> Vec<u8> {
    let mut command = oracle.command();
    command
        .arg("enc")
        .arg(format!("-aes-{}-ecb", key.len() * 8))
        .args(["-K", &to_hex(key), "-nopad"]);
    if decrypt {
        command.arg("-d");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the oracle");
    let mut stdin = child.stdin.take().expect("oracle stdin");
    stdin.write_all(input).expect("write to the oracle");
    drop(stdin);
    let output = child.wait_with_output().expect("wait for the oracle");
    assert!(
        output.status.success(),
        "{}: {}",
        oracle.version,
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Encrypt and decrypt [`BLOCKS`] blocks under each of [`KEYS`] keys of
/// `key_len` bytes, with oxi-ssl and with every oracle, and compare.
fn compare_with_oracles(key_len: usize) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(u64::try_from(key_len).unwrap_or_default());
        let mut compared = 0;
        for _ in 0..KEYS {
            let mut key = vec![0u8; key_len];
            rng.fill(&mut key);
            let aes = Aes::new(&key).expect("valid key length");
            let mut blocks = vec![[0u8; BLOCK_SIZE]; BLOCKS];
            rng.fill(blocks.as_flattened_mut());
            let input = blocks.as_flattened().to_vec();

            aes.encrypt_blocks(&mut blocks);
            let expected = oracle_ecb(oracle, &key, false, &input);
            assert_eq!(
                to_hex(blocks.as_flattened()),
                to_hex(&expected),
                "{} encrypt, key {}",
                oracle.version,
                to_hex(&key)
            );

            let mut blocks = vec![[0u8; BLOCK_SIZE]; BLOCKS];
            blocks.as_flattened_mut().copy_from_slice(&input);
            aes.decrypt_blocks(&mut blocks);
            let expected = oracle_ecb(oracle, &key, true, &input);
            assert_eq!(
                to_hex(blocks.as_flattened()),
                to_hex(&expected),
                "{} decrypt, key {}",
                oracle.version,
                to_hex(&key)
            );
            compared += 2 * BLOCKS;
        }
        println!(
            "oracle {}: {compared} AES-{} blocks match",
            oracle.version,
            key_len * 8
        );
    }
}

#[test]
fn aes128_ecb_matches_every_oracle() {
    compare_with_oracles(16);
}

#[test]
fn aes192_ecb_matches_every_oracle() {
    compare_with_oracles(24);
}

#[test]
fn aes256_ecb_matches_every_oracle() {
    compare_with_oracles(32);
}
