//! Differential tests for AES-CBC against every oracle's
//! `openssl enc -aes-<n>-cbc -K <hex> -iv <hex> -nosalt`, with PKCS#7
//! padding and with `-nopad`, over every input length from 0 to
//! [`MAX_LEN`] bytes, and over inputs of 17 to 40 blocks
//! ([`LONG_BLOCKS`]), which decrypt in more than one batch.
//!
//! Both directions run. Encryption takes random plaintext. Decryption takes
//! the oracle's own ciphertext, and with padding also random bytes, whose
//! padding is almost never valid. Where the oracle fails (a partial block,
//! bad padding), oxi-ssl must fail too and must have written exactly the
//! bytes the oracle wrote before failing.
//!
//! Inputs come from a fixed-seed generator, so a failure reproduces. Each
//! test skips, saying so on stderr, when there is no oracle.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::Stdio;

use oxi_ssl::symm::{
    Aes, BLOCK_SIZE, CbcDecryptor, CbcEncryptor, Padding, cbc_decrypt, cbc_encrypt,
};
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

/// The longest input of the every-length range, in bytes.
const MAX_LEN: usize = 100;

/// Block counts past the 16 blocks oxi-ssl decrypts per batch. For each `n`
/// the inputs are `16n − 9` bytes (an `n`-block padded ciphertext, a partial
/// block without padding) and `16n` bytes (`n` blocks without padding).
const LONG_BLOCKS: core::ops::RangeInclusive<usize> = 17..=40;

/// Runs per input length and key size: padded encryption, padded decryption
/// of that ciphertext, padded decryption of random bytes, unpadded
/// encryption, and unpadded decryption.
const RUNS_PER_LENGTH: usize = 5;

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

struct Run<'a> {
    key: &'a [u8],
    iv: &'a [u8; BLOCK_SIZE],
    padding: Padding,
    decrypt: bool,
}

impl Run<'_> {
    fn oracle(&self, oracle: &Oracle, input: &[u8]) -> Outcome {
        let mut command = oracle.command();
        command
            .arg("enc")
            .arg(format!("-aes-{}-cbc", self.key.len() * 8))
            .args(["-K", &to_hex(self.key), "-iv", &to_hex(self.iv), "-nosalt"]);
        if self.padding == Padding::None {
            command.arg("-nopad");
        }
        if self.decrypt {
            command.arg("-d");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the oracle");
        let mut stdin = child.stdin.take().expect("oracle stdin");
        stdin.write_all(input).expect("write to the oracle");
        drop(stdin);
        let output = child.wait_with_output().expect("wait for the oracle");
        Outcome {
            output: output.stdout,
            succeeded: output.status.success(),
        }
    }

    /// Stream `input` in two updates, split at `split`, then finish; check
    /// that the one-shot function agrees.
    fn oxi(&self, input: &[u8], split: usize) -> Outcome {
        let aes = Aes::new(self.key).expect("valid key length");
        let (first, second) = input.split_at(split);
        let mut output = Vec::new();
        let finished = if self.decrypt {
            let mut decryptor = CbcDecryptor::new(&aes, self.iv, self.padding);
            decryptor.update(first, &mut output);
            decryptor.update(second, &mut output);
            decryptor.finish(&mut output)
        } else {
            let mut encryptor = CbcEncryptor::new(&aes, self.iv, self.padding);
            encryptor.update(first, &mut output);
            encryptor.update(second, &mut output);
            encryptor.finish(&mut output)
        };
        let one_shot = if self.decrypt {
            cbc_decrypt(&aes, self.iv, input, self.padding)
        } else {
            cbc_encrypt(&aes, self.iv, input, self.padding)
        };
        match (&finished, &one_shot) {
            (Ok(()), Ok(whole)) => assert_eq!(whole, &output, "one-shot output"),
            (Err(streamed), Err(whole)) => assert_eq!(streamed, whole, "one-shot error"),
            _ => panic!("streamed {finished:?}, one-shot {one_shot:?}"),
        }
        Outcome {
            output,
            succeeded: finished.is_ok(),
        }
    }

    /// Run both and compare; return the oracle's outcome.
    fn compare(&self, oracle: &Oracle, input: &[u8], split: usize) -> Outcome {
        let expected = self.oracle(oracle, input);
        let actual = self.oxi(input, split);
        assert_eq!(
            actual,
            expected,
            "{}: {}-bit key, {:?}, {}, {} bytes",
            oracle.version,
            self.key.len() * 8,
            self.padding,
            if self.decrypt { "decrypt" } else { "encrypt" },
            input.len()
        );
        expected
    }
}

/// Every run for `key_len`-byte keys against every oracle.
fn compare_with_oracles(key_len: usize) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(0xcbc0 + u64::try_from(key_len).unwrap_or_default());
        let mut runs = 0;
        let mut failures = 0;
        let lengths = (0..=MAX_LEN).chain(LONG_BLOCKS.flat_map(|n| [16 * n - 9, 16 * n]));
        for len in lengths {
            let key = rng.bytes(key_len);
            let iv: [u8; BLOCK_SIZE] = rng.bytes(BLOCK_SIZE).try_into().expect("one block");
            let plaintext = rng.bytes(len);
            let noise = rng.bytes(len);
            let split = len * 2 / 5;
            let run = |padding, decrypt| Run {
                key: &key,
                iv: &iv,
                padding,
                decrypt,
            };

            let sealed = run(Padding::Pkcs7, false).compare(oracle, &plaintext, split);
            assert!(
                sealed.succeeded,
                "{}: padded encryption failed",
                oracle.version
            );
            let opened = run(Padding::Pkcs7, true).compare(oracle, &sealed.output, split);
            assert_eq!(opened.output, plaintext, "{}: round trip", oracle.version);
            let garbled = run(Padding::Pkcs7, true).compare(oracle, &noise, split);
            let unpadded = run(Padding::None, false).compare(oracle, &plaintext, split);
            let decrypted = run(Padding::None, true).compare(oracle, &noise, split);
            runs += RUNS_PER_LENGTH;
            failures += [garbled, unpadded, decrypted]
                .iter()
                .filter(|outcome| !outcome.succeeded)
                .count();
        }
        assert_eq!(
            runs,
            (MAX_LEN + 1 + 2 * LONG_BLOCKS.count()) * RUNS_PER_LENGTH
        );
        eprintln!(
            "{}: {runs} AES-{} CBC runs match, {failures} of them failures",
            oracle.version,
            key_len * 8
        );
    }
}

#[test]
fn aes_128_cbc_matches_the_oracles() {
    compare_with_oracles(16);
}

#[test]
fn aes_192_cbc_matches_the_oracles() {
    compare_with_oracles(24);
}

#[test]
fn aes_256_cbc_matches_the_oracles() {
    compare_with_oracles(32);
}
