//! Differential tests for AES key wrap against every oracle's
//! `openssl enc -aes-<n>-wrap|wrap-pad|wrap-inv|wrap-pad-inv -K <hex>
//! -nosalt -in <file>`, for every key size, over every key data length from
//! 0 to 48 bytes and two long ones, wrapping and unwrapping: the oracle's own
//! output, that output with one bit flipped, and random bytes. One run per
//! cipher also sets the integrity check value with `-iv`.
//!
//! `enc` wraps only a file it can read whole (from standard input it fails
//! with "Unstreamable cipher mode"), and only up to 4096 bytes in 3.5.10,
//! which wraps each 4096-byte piece on its own. An empty input never reaches
//! the cipher, so the oracle succeeds and writes nothing, where the library
//! refuses to wrap or unwrap nothing; the CLI must answer an empty input
//! itself (docs/research/symm-modes.md).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Stdio;

use oxi_ssl::symm::{Aes, AesKw, AesKwp, Error};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

const MAX_LEN: usize = 48;
/// The longest wrap whose output 3.5.10 still unwraps in one piece is 4088
/// bytes, which wraps to 4096.
const LONG: [usize; 2] = [4080, 4088];

/// splitmix64, for deterministic keys and inputs.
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

impl Outcome {
    /// The oracle's outcome for the library's result: what it returned, or
    /// nothing and a failure. An empty input is the oracle's empty success.
    fn of(input: &[u8], result: Result<Vec<u8>, Error>) -> Self {
        match result {
            _ if input.is_empty() => Self {
                output: Vec::new(),
                succeeded: true,
            },
            Ok(output) => Self {
                output,
                succeeded: true,
            },
            Err(_) => Self {
                output: Vec::new(),
                succeeded: false,
            },
        }
    }
}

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

/// One of the four wrap ciphers `enc` names.
#[derive(Clone, Copy, Debug)]
struct Cipher {
    padded: bool,
    inverse: bool,
}

impl Cipher {
    fn name(self, key_len: usize) -> String {
        let pad = if self.padded { "-pad" } else { "" };
        let inv = if self.inverse { "-inv" } else { "" };
        format!("-aes-{}-wrap{pad}{inv}", key_len * 8)
    }

    /// The library's wrap or unwrap, with `iv` when given.
    fn run(
        self,
        key: &[u8],
        iv: Option<&[u8]>,
        unwrap: bool,
        input: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let aes = Aes::new(key).expect("valid key length");
        if self.padded {
            let mut kwp = if self.inverse {
                AesKwp::new_inverse(aes)
            } else {
                AesKwp::new(aes)
            };
            if let Some(iv) = iv {
                kwp = kwp.with_iv(iv.try_into().expect("4-byte IV"));
            }
            if unwrap {
                kwp.unwrap(input)
            } else {
                kwp.wrap(input)
            }
        } else {
            let mut kw = if self.inverse {
                AesKw::new_inverse(aes)
            } else {
                AesKw::new(aes)
            };
            if let Some(iv) = iv {
                kw = kw.with_iv(iv.try_into().expect("8-byte IV"));
            }
            if unwrap {
                kw.unwrap(input)
            } else {
                kw.wrap(input)
            }
        }
    }
}

fn compare_with_oracles(cipher: Cipher) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        for key_len in [16, 24, 32] {
            let mut rng = TestRng(0x3394 + key_len as u64 + u64::from(cipher.padded) * 7);
            let (mut runs, mut failures) = (0, 0);
            for len in (0..=MAX_LEN).chain(LONG) {
                let key = rng.bytes(key_len);
                let key_data = rng.bytes(len);
                // The last length also sets the integrity check value.
                let iv = (len == MAX_LEN).then(|| rng.bytes(if cipher.padded { 4 } else { 8 }));
                let name = format!("kw-{}-{cipher:?}-{key_len}-{len}", oracle.release.0);
                let mut args = vec![
                    cipher.name(key_len),
                    "-K".into(),
                    to_hex(&key),
                    "-nosalt".into(),
                ];
                if let Some(iv) = &iv {
                    args.extend(["-iv".into(), to_hex(iv)]);
                }
                let at = format!(
                    "{}: {cipher:?}, {}-bit key, {len} bytes",
                    oracle.version,
                    key_len * 8
                );
                let wrapped = run_oracle(oracle, &args, &key_data, &name);
                let ours = cipher.run(&key, iv.as_deref(), false, &key_data);
                assert_eq!(wrapped, Outcome::of(&key_data, ours), "{at}: wrap");

                args.push("-d".into());
                let mut flipped = wrapped.output.clone();
                if let Some(byte) = flipped.get_mut(len / 2) {
                    *byte ^= 0x10;
                }
                let noise = rng.bytes(wrapped.output.len().max(len));
                let own = wrapped.output.clone();
                let mut outcomes = vec![wrapped];
                for (input, what) in [(&own, "unwrap"), (&flipped, "flipped"), (&noise, "noise")] {
                    let oracle_run = run_oracle(oracle, &args, input, &name);
                    let ours = cipher.run(&key, iv.as_deref(), true, input);
                    assert_eq!(oracle_run, Outcome::of(input, ours), "{at}: {what}");
                    outcomes.push(oracle_run);
                }
                if outcomes[0].succeeded && len > 0 {
                    assert_eq!(outcomes[1].output, key_data, "{at}: round trip");
                }
                runs += outcomes.len();
                failures += outcomes.iter().filter(|o| !o.succeeded).count();
            }
            eprintln!(
                "{}: {runs} AES-{} {cipher:?} runs match, {failures} of them failures",
                oracle.version,
                key_len * 8
            );
        }
    }
}

#[test]
fn aes_wrap_matches_the_oracles() {
    compare_with_oracles(Cipher {
        padded: false,
        inverse: false,
    });
}

#[test]
fn aes_wrap_pad_matches_the_oracles() {
    compare_with_oracles(Cipher {
        padded: true,
        inverse: false,
    });
}

#[test]
fn aes_wrap_inv_matches_the_oracles() {
    compare_with_oracles(Cipher {
        padded: false,
        inverse: true,
    });
}

#[test]
fn aes_wrap_pad_inv_matches_the_oracles() {
    compare_with_oracles(Cipher {
        padded: true,
        inverse: true,
    });
}

/// The library refuses to wrap or unwrap nothing, which the oracle's `enc`
/// never passes to the cipher.
#[test]
fn empty_key_data_is_refused_by_the_library() {
    let aes = Aes::new(&[0; 16]).expect("valid key length");
    assert_eq!(
        AesKw::new(&aes).wrap(&[]),
        Err(Error::InvalidInputLength { len: 0 })
    );
    assert_eq!(
        AesKw::new(&aes).unwrap(&[]),
        Err(Error::InvalidInputLength { len: 0 })
    );
    assert_eq!(
        AesKwp::new(&aes).wrap(&[]),
        Err(Error::InvalidInputLength { len: 0 })
    );
    assert_eq!(
        AesKwp::new(&aes).unwrap(&[]),
        Err(Error::InvalidInputLength { len: 0 })
    );
}
