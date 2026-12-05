//! Differential tests for AES-CFB1, AES-CFB8, and AES-CFB128 against every
//! oracle's `openssl enc -aes-<n>-cfb1|cfb8|cfb -K <hex> -iv <hex> -nosalt`,
//! in both directions, for every key size, over every input length from 0
//! to 48 bytes (three blocks) and a few long ones that the oracle reads in
//! more than one piece.
//!
//! oxi-ssl streams each input in three calls, split at fixed points, so the
//! comparison also checks that the output does not depend on the split.
//! Decryption takes the oracle's own ciphertext. Every run must succeed:
//! CFB takes any length. Inputs come from a fixed-seed generator.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::Stdio;

use oxi_ssl::symm::{Aes, BLOCK_SIZE, Cfb1, Cfb8, Cfb128};
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

/// Every length up to three blocks, then lengths the oracle reads in
/// several pieces.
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

/// Run `oracle enc` with `args` on `input` through stdin; its output, or
/// None if it failed.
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

#[derive(Clone, Copy, Debug)]
enum Segment {
    Bit,
    Byte,
    Block,
}

impl Segment {
    fn oracle_name(self, key_len: usize) -> String {
        let suffix = match self {
            Self::Bit => "cfb1",
            Self::Byte => "cfb8",
            Self::Block => "cfb",
        };
        format!("-aes-{}-{suffix}", key_len * 8)
    }
}

/// oxi-ssl's output for `input`, streamed in three calls.
fn oxi(
    segment: Segment,
    key: &[u8],
    iv: &[u8; BLOCK_SIZE],
    decrypt: bool,
    input: &[u8],
) -> Vec<u8> {
    let aes = Aes::new(key).expect("valid key length");
    let mut data = input.to_vec();
    let (a, rest) = data.split_at_mut(input.len() / 3);
    let (b, c) = rest.split_at_mut(rest.len() / 2);
    match segment {
        Segment::Bit => {
            let mut cfb = Cfb1::new(&aes, iv);
            for part in [a, b, c] {
                if decrypt {
                    cfb.decrypt(part)
                } else {
                    cfb.encrypt(part)
                }
            }
        }
        Segment::Byte => {
            let mut cfb = Cfb8::new(&aes, iv);
            for part in [a, b, c] {
                if decrypt {
                    cfb.decrypt(part)
                } else {
                    cfb.encrypt(part)
                }
            }
        }
        Segment::Block => {
            let mut cfb = Cfb128::new(&aes, iv);
            for part in [a, b, c] {
                if decrypt {
                    cfb.decrypt(part)
                } else {
                    cfb.encrypt(part)
                }
            }
        }
    }
    data
}

fn compare_with_oracles(segment: Segment, key_len: usize) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(0xcfb0 + key_len as u64);
        let mut runs = 0;
        let lengths = (0..=MAX_LEN).chain(LONG);
        for len in lengths {
            let key = rng.bytes(key_len);
            let iv: [u8; BLOCK_SIZE] = rng.bytes(BLOCK_SIZE).try_into().expect("one block");
            let plaintext = rng.bytes(len);
            let mut args = vec![
                segment.oracle_name(key_len),
                "-K".into(),
                to_hex(&key),
                "-iv".into(),
                to_hex(&iv),
                "-nosalt".into(),
            ];
            let at = format!(
                "{}: {segment:?}, {}-bit key, {len} bytes",
                oracle.version,
                key_len * 8
            );
            let ciphertext = run_oracle(oracle, &args, &plaintext)
                .unwrap_or_else(|| panic!("{at}: oracle failed"));
            assert_eq!(
                oxi(segment, &key, &iv, false, &plaintext),
                ciphertext,
                "{at}: encrypt"
            );
            args.push("-d".into());
            let decrypted = run_oracle(oracle, &args, &ciphertext)
                .unwrap_or_else(|| panic!("{at}: oracle failed"));
            assert_eq!(decrypted, plaintext, "{at}: oracle round trip");
            assert_eq!(
                oxi(segment, &key, &iv, true, &ciphertext),
                plaintext,
                "{at}: decrypt"
            );
            runs += 2;
        }
        assert_eq!(runs, 2 * (MAX_LEN + 1 + LONG.len()));
        eprintln!(
            "{}: {runs} AES-{} {segment:?} CFB runs match",
            oracle.version,
            key_len * 8
        );
    }
}

#[test]
fn aes_cfb1_matches_the_oracles() {
    for key_len in [16, 24, 32] {
        compare_with_oracles(Segment::Bit, key_len);
    }
}

#[test]
fn aes_cfb8_matches_the_oracles() {
    for key_len in [16, 24, 32] {
        compare_with_oracles(Segment::Byte, key_len);
    }
}

#[test]
fn aes_cfb128_matches_the_oracles() {
    for key_len in [16, 24, 32] {
        compare_with_oracles(Segment::Block, key_len);
    }
}
