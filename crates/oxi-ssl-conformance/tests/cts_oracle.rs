//! Differential tests for AES-CBC-CS1 against every oracle's
//! `openssl enc -aes-<n>-cbc-cts -K <hex> -iv <hex> -nosalt -in <file>`,
//! in both directions, for every key size, over every input length from 0
//! to 48 bytes and a few long ones. `enc` offers no way to choose CS2 or
//! CS3, so their known answers come from ACVP and RFC 3962 (cts_kat.rs).
//!
//! The oracle runs ciphertext stealing on each piece it reads as a whole
//! message, and refuses a second piece: 4.1.1 reads 8192 bytes at a time
//! and 3.5.10 reads 4096. An empty input never reaches the cipher, so the
//! oracle succeeds and writes nothing, where `cbc_cts_encrypt` refuses it as
//! shorter than a block; the CLI must answer an empty input itself
//! (docs/research/symm-modes.md). Both are checked here as they are.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Stdio;

use oxi_ssl::symm::{Aes, BLOCK_SIZE, CtsMode, Error, cbc_cts_decrypt, cbc_cts_encrypt};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

const MAX_LEN: usize = 48;
const LONG: [usize; 4] = [100, 4096, 5000, 8209];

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

/// What a run wrote and whether it succeeded.
#[derive(Debug, PartialEq)]
struct Outcome {
    output: Vec<u8>,
    succeeded: bool,
}

/// Run `oracle enc` with `args` on `input`, written to a file named `name`.
fn run_oracle(oracle: &Oracle, args: &[String], input: &[u8], name: &str) -> Outcome {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, input).expect("write the input file");
    let output = oracle
        .command()
        .arg("enc")
        .args(args)
        .arg("-in")
        .arg(&path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output_in_time()
        .expect("run the oracle");
    std::fs::remove_file(&path).expect("remove the input file");
    Outcome {
        output: output.stdout,
        succeeded: output.status.success(),
    }
}

/// What the oracle does with `input`: CBC-CS1 on each piece it reads, and a
/// failure at the second piece; nothing, successfully, for an empty input.
fn expected(
    oracle: &Oracle,
    key: &[u8],
    iv: &[u8; BLOCK_SIZE],
    decrypt: bool,
    input: &[u8],
) -> Outcome {
    let piece = if oracle.at_least(4, 0) { 8192 } else { 4096 };
    if input.is_empty() {
        return Outcome {
            output: Vec::new(),
            succeeded: true,
        };
    }
    let first = &input[..input.len().min(piece)];
    let mut output = first.to_vec();
    let aes = Aes::new(key).expect("valid key length");
    let result = if decrypt {
        cbc_cts_decrypt(&aes, iv, &mut output, CtsMode::Cs1)
    } else {
        cbc_cts_encrypt(&aes, iv, &mut output, CtsMode::Cs1)
    };
    match result {
        Ok(()) => Outcome {
            succeeded: first.len() == input.len(),
            output,
        },
        Err(err) => {
            assert_eq!(err, Error::InvalidInputLength { len: first.len() });
            Outcome {
                output: Vec::new(),
                succeeded: false,
            }
        }
    }
}

fn compare_with_oracles(key_len: usize) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(0xc75 + key_len as u64);
        let (mut runs, mut failures) = (0, 0);
        for len in (0..=MAX_LEN).chain(LONG) {
            let key = rng.bytes(key_len);
            let iv: [u8; BLOCK_SIZE] = rng.bytes(BLOCK_SIZE).try_into().expect("one block");
            let plaintext = rng.bytes(len);
            let noise = rng.bytes(len);
            let name = format!("cts-{}-{key_len}-{len}", oracle.release.0);
            let mut args = vec![
                format!("-aes-{}-cbc-cts", key_len * 8),
                "-K".into(),
                to_hex(&key),
                "-iv".into(),
                to_hex(&iv),
                "-nosalt".into(),
            ];
            let at = format!("{}: {}-bit key, {len} bytes", oracle.version, key_len * 8);
            let sealed = run_oracle(oracle, &args, &plaintext, &name);
            assert_eq!(
                sealed,
                expected(oracle, &key, &iv, false, &plaintext),
                "{at}: encrypt"
            );
            args.push("-d".into());
            let opened = run_oracle(oracle, &args, &sealed.output, &name);
            assert_eq!(
                opened,
                expected(oracle, &key, &iv, true, &sealed.output),
                "{at}: decrypt"
            );
            let garbled = run_oracle(oracle, &args, &noise, &name);
            assert_eq!(
                garbled,
                expected(oracle, &key, &iv, true, &noise),
                "{at}: decrypt noise"
            );
            if len >= BLOCK_SIZE && sealed.succeeded {
                assert_eq!(opened.output, plaintext, "{at}: round trip");
            }
            runs += 3;
            failures += [sealed, opened, garbled]
                .iter()
                .filter(|o| !o.succeeded)
                .count();
        }
        assert_eq!(runs, 3 * (MAX_LEN + 1 + LONG.len()));
        eprintln!(
            "{}: {runs} AES-{} CBC-CS1 runs match, {failures} of them failures",
            oracle.version,
            key_len * 8
        );
    }
}

/// The library refuses what the oracle accepts as an empty run.
#[test]
fn an_empty_input_is_refused_by_the_library() {
    let aes = Aes::new(&[0; 16]).expect("valid key length");
    for mode in [CtsMode::Cs1, CtsMode::Cs2, CtsMode::Cs3] {
        assert_eq!(
            cbc_cts_encrypt(&aes, &[0; 16], &mut [], mode),
            Err(Error::InvalidInputLength { len: 0 })
        );
    }
}

#[test]
fn aes_128_cbc_cts_matches_the_oracles() {
    compare_with_oracles(16);
}

#[test]
fn aes_192_cbc_cts_matches_the_oracles() {
    compare_with_oracles(24);
}

#[test]
fn aes_256_cbc_cts_matches_the_oracles() {
    compare_with_oracles(32);
}
