//! Differential tests for AES-CTR against every oracle's
//! `openssl enc -aes-<n>-ctr -K <hex> -iv <hex> -nosalt`, over every input
//! length from 0 to [`MAX_LEN`] bytes, both directions.
//!
//! Half the IVs sit a few blocks below 2^128, so the 128-bit counter wraps
//! inside the message. Inputs come from a fixed-seed generator, so a failure
//! reproduces. Each test skips, saying so on stderr, when there is no oracle.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::Stdio;

use oxi_ssl::symm::{Aes, BLOCK_SIZE, Ctr};
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

/// The longest input, in bytes.
const MAX_LEN: usize = 100;

/// splitmix64, for deterministic keys, IVs, and inputs.
struct TestRng(u64);

impl TestRng {
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        for chunk in bytes.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        bytes
    }
}

fn oracle_ctr(
    oracle: &Oracle,
    key: &[u8],
    iv: &[u8; BLOCK_SIZE],
    decrypt: bool,
    input: &[u8],
) -> Vec<u8> {
    let mut command = oracle.command();
    command
        .arg("enc")
        .arg(format!("-aes-{}-ctr", key.len() * 8))
        .args(["-K", &to_hex(key), "-iv", &to_hex(iv), "-nosalt"]);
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

/// Apply the keystream in two calls, split at `split`.
fn oxi_ctr(key: &[u8], iv: &[u8; BLOCK_SIZE], input: &[u8], split: usize) -> Vec<u8> {
    let aes = Aes::new(key).expect("valid key length");
    let mut ctr = Ctr::new(&aes, iv);
    let mut output = input.to_vec();
    let (first, second) = output.split_at_mut(split);
    ctr.apply_keystream(first);
    ctr.apply_keystream(second);
    output
}

/// Encrypt random plaintext and decrypt random ciphertext of every length,
/// under `key_len`-byte keys, with oxi-ssl and with every oracle.
fn compare_with_oracles(key_len: usize) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(0xc7e0 + u64::try_from(key_len).unwrap_or_default());
        let mut runs = 0;
        let mut wraps = 0;
        for len in 0..=MAX_LEN {
            let key = rng.bytes(key_len);
            let mut iv: [u8; BLOCK_SIZE] = rng.bytes(BLOCK_SIZE).try_into().expect("one block");
            if len % 2 == 1 {
                // Start 1 to 4 blocks below the wrap.
                iv = (u128::MAX - u128::from(iv[0] % 4)).to_be_bytes();
                wraps += usize::from(len > (usize::from(iv[15] ^ 0xff) + 1) * BLOCK_SIZE);
            }
            let split = len * 3 / 7;
            for decrypt in [false, true] {
                let input = rng.bytes(len);
                assert_eq!(
                    oxi_ctr(&key, &iv, &input, split),
                    oracle_ctr(oracle, &key, &iv, decrypt, &input),
                    "{}: {}-bit key, iv {}, decrypt {decrypt}, {len} bytes",
                    oracle.version,
                    key_len * 8,
                    to_hex(&iv)
                );
                runs += 1;
            }
        }
        assert_eq!(runs, (MAX_LEN + 1) * 2);
        eprintln!(
            "{}: {runs} AES-{} CTR runs match, {wraps} lengths cross the counter wrap",
            oracle.version,
            key_len * 8
        );
    }
}

#[test]
fn aes_128_ctr_matches_the_oracles() {
    compare_with_oracles(16);
}

#[test]
fn aes_192_ctr_matches_the_oracles() {
    compare_with_oracles(24);
}

#[test]
fn aes_256_ctr_matches_the_oracles() {
    compare_with_oracles(32);
}
