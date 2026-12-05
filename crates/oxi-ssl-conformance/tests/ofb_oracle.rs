//! Differential tests for AES-OFB against every oracle's
//! `openssl enc -aes-<n>-ofb -K <hex> -iv <hex> -nosalt`, in both
//! directions, for every key size, over every input length from 0 to 48
//! bytes (three blocks) and a few long ones that the oracle reads in more
//! than one piece. oxi-ssl streams each input in three calls. Every run must
//! succeed: OFB takes any length. Inputs come from a fixed-seed generator.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::Stdio;

use oxi_ssl::symm::{Aes, BLOCK_SIZE, Ofb};
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

const MAX_LEN: usize = 48;
const LONG: [usize; 4] = [1000, 4113, 8209, 20_000];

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

fn run_oracle(oracle: &Oracle, args: &[String], input: &[u8]) -> Option<Vec<u8>> {
    let mut child = oracle
        .command()
        .arg("enc")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the oracle");
    let mut stdin = child.stdin.take().expect("oracle stdin");
    stdin.write_all(input).expect("write to the oracle");
    drop(stdin);
    let output = child.wait_with_output().expect("wait for the oracle");
    output.status.success().then_some(output.stdout)
}

fn oxi(key: &[u8], iv: &[u8; BLOCK_SIZE], input: &[u8]) -> Vec<u8> {
    let mut ofb = Ofb::new(Aes::new(key).expect("valid key length"), iv);
    let mut data = input.to_vec();
    let (a, rest) = data.split_at_mut(input.len() / 3);
    let (b, c) = rest.split_at_mut(rest.len() / 2);
    for part in [a, b, c] {
        ofb.apply_keystream(part);
    }
    data
}

fn compare_with_oracles(key_len: usize) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(0x0fb0 + key_len as u64);
        let mut runs = 0;
        for len in (0..=MAX_LEN).chain(LONG) {
            let key = rng.bytes(key_len);
            let iv: [u8; BLOCK_SIZE] = rng.bytes(BLOCK_SIZE).try_into().expect("one block");
            let plaintext = rng.bytes(len);
            let mut args = vec![
                format!("-aes-{}-ofb", key_len * 8),
                "-K".into(),
                to_hex(&key),
                "-iv".into(),
                to_hex(&iv),
                "-nosalt".into(),
            ];
            let at = format!("{}: {}-bit key, {len} bytes", oracle.version, key_len * 8);
            let ciphertext = run_oracle(oracle, &args, &plaintext)
                .unwrap_or_else(|| panic!("{at}: oracle failed"));
            assert_eq!(oxi(&key, &iv, &plaintext), ciphertext, "{at}: encrypt");
            args.push("-d".into());
            let decrypted = run_oracle(oracle, &args, &ciphertext)
                .unwrap_or_else(|| panic!("{at}: oracle failed"));
            assert_eq!(decrypted, plaintext, "{at}: oracle round trip");
            assert_eq!(oxi(&key, &iv, &ciphertext), plaintext, "{at}: decrypt");
            runs += 2;
        }
        assert_eq!(runs, 2 * (MAX_LEN + 1 + LONG.len()));
        eprintln!(
            "{}: {runs} AES-{} OFB runs match",
            oracle.version,
            key_len * 8
        );
    }
}

#[test]
fn aes_128_ofb_matches_the_oracles() {
    compare_with_oracles(16);
}

#[test]
fn aes_192_ofb_matches_the_oracles() {
    compare_with_oracles(24);
}

#[test]
fn aes_256_ofb_matches_the_oracles() {
    compare_with_oracles(32);
}
