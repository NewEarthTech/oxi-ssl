//! Differential tests for Triple DES, Camellia, and ARIA against every
//! oracle's `openssl enc -<name>-<mode> -K <hex> [-iv <hex>] -nosalt
//! [-nopad] [-d]`, in every mode enc runs each in: DES-EDE3 in ECB, CBC,
//! CFB64, CFB1, CFB8, and OFB; DES-EDE in ECB, CBC, CFB64, and OFB; Camellia
//! in ECB, CBC, CFB128, CFB1, CFB8, OFB, CTR, and CBC-CTS; ARIA in ECB, CBC,
//! CFB128, CFB1, CFB8, OFB, and CTR, each for every key size. enc refuses
//! ARIA's GCM and CCM, and a test checks that it does.
//!
//! For each mode, every input length from 0 to three blocks and a few long
//! ones the oracle reads in more than one piece run in both directions, each
//! with its own key, IV, and input from a fixed-seed generator. Decryption
//! takes the oracle's own output, and for ECB and CBC also random bytes,
//! whose padding is almost never valid; ECB and CBC also run with `-nopad`,
//! where a partial block fails. Where the oracle fails, oxi-ssl must fail too
//! and must have written exactly the bytes the oracle wrote before failing.
//! Streams are fed in three pieces, so the output must not depend on where
//! calls split the data.

#![forbid(unsafe_code)]

use std::process::Stdio;

use oxi_ssl::symm::{
    Aria, BlockCipher, Camellia, CbcDecryptor, CbcEncryptor, Cfb, Cfb1, Cfb8, Ctr, CtsMode, DesEde,
    DesEde3, Ofb, Padding, cbc_cts_decrypt, cbc_cts_encrypt,
};
use oxi_ssl_conformance::ChildDeadline;
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

/// Lengths the oracle reads in more than one piece.
const LONG: [usize; 4] = [1000, 4113, 8209, 20_000];

/// CBC-CTS lengths: OpenSSL runs ciphertext stealing on each piece enc
/// reads, 4096 bytes at a time in 3.5.10, so longer inputs differ
/// (docs/research/symm-modes.md).
const CTS_LONG: [usize; 2] = [1000, 4096];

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

/// A mode `enc` runs.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Ecb,
    Cbc,
    /// CFB with full-block segments: `-cfb`.
    Cfb,
    Cfb1,
    Cfb8,
    Ofb,
    Ctr,
    CbcCts,
}

impl Mode {
    fn suffix(self) -> &'static str {
        match self {
            Self::Ecb => "ecb",
            Self::Cbc => "cbc",
            Self::Cfb => "cfb",
            Self::Cfb1 => "cfb1",
            Self::Cfb8 => "cfb8",
            Self::Ofb => "ofb",
            Self::Ctr => "ctr",
            Self::CbcCts => "cbc-cts",
        }
    }

    fn padded(self) -> bool {
        matches!(self, Self::Ecb | Self::Cbc)
    }
}

/// What a run wrote and whether it succeeded.
#[derive(Debug, PartialEq)]
struct Outcome {
    output: Vec<u8>,
    succeeded: bool,
}

/// One run: the mode, padding, direction, IV, and input.
struct Run<'a, const N: usize> {
    mode: Mode,
    padding: Padding,
    decrypt: bool,
    iv: &'a [u8; N],
    input: &'a [u8],
}

/// Run `oracle enc` with `args` on `input` through stdin.
fn run_oracle(oracle: &Oracle, args: &[String], input: &[u8]) -> Outcome {
    let mut child = oracle
        .command()
        .arg("enc")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the oracle");
    oxi_ssl_conformance::send_input(&mut child, input);
    let output = child
        .wait_with_output_in_time()
        .expect("wait for the oracle");
    Outcome {
        output: output.stdout,
        succeeded: output.status.success(),
    }
}

/// oxi-ssl's outcome for the modes of either block size: ECB, CBC, CFB,
/// CFB1, CFB8, and OFB.
fn oxi<const N: usize, C: BlockCipher<N>>(cipher: C, run: &Run<'_, N>) -> Outcome {
    let input = run.input;
    let (a, rest) = input.split_at(input.len() / 3);
    let (b, c) = rest.split_at(rest.len() / 2);
    let mut output = input.to_vec();
    let succeeded = match run.mode {
        Mode::Ecb => return ecb(&cipher, input, run.padding, run.decrypt),
        Mode::Cbc => {
            output.clear();
            let finished = if run.decrypt {
                let mut cbc = CbcDecryptor::new(cipher, run.iv, run.padding);
                for part in [a, b, c] {
                    cbc.update(part, &mut output);
                }
                cbc.finish(&mut output)
            } else {
                let mut cbc = CbcEncryptor::new(cipher, run.iv, run.padding);
                for part in [a, b, c] {
                    cbc.update(part, &mut output);
                }
                cbc.finish(&mut output)
            };
            finished.is_ok()
        }
        Mode::Cfb => {
            let mut cfb = Cfb::new(cipher, run.iv);
            for part in pieces(&mut output, a.len(), b.len()) {
                if run.decrypt {
                    cfb.decrypt(part);
                } else {
                    cfb.encrypt(part);
                }
            }
            true
        }
        Mode::Cfb1 => {
            let mut cfb = Cfb1::new(cipher, run.iv);
            for part in pieces(&mut output, a.len(), b.len()) {
                if run.decrypt {
                    cfb.decrypt(part);
                } else {
                    cfb.encrypt(part);
                }
            }
            true
        }
        Mode::Cfb8 => {
            let mut cfb = Cfb8::new(cipher, run.iv);
            for part in pieces(&mut output, a.len(), b.len()) {
                if run.decrypt {
                    cfb.decrypt(part);
                } else {
                    cfb.encrypt(part);
                }
            }
            true
        }
        Mode::Ofb => {
            let mut ofb = Ofb::new(cipher, run.iv);
            for part in pieces(&mut output, a.len(), b.len()) {
                ofb.apply_keystream(part);
            }
            true
        }
        Mode::Ctr | Mode::CbcCts => panic!("{:?} takes 16-byte blocks", run.mode),
    };
    Outcome { output, succeeded }
}

/// oxi-ssl's outcome for every mode of a 16-byte block cipher: CTR and
/// CBC-CTS (CS1, as enc runs it), then the others through [`oxi`].
fn oxi_wide<C: BlockCipher>(cipher: C, run: &Run<'_, 16>) -> Outcome {
    let input = run.input;
    let mut output = input.to_vec();
    match run.mode {
        Mode::Ctr => {
            let mut ctr = Ctr::new(cipher, run.iv);
            let (a, b) = (input.len() / 3, (input.len() - input.len() / 3) / 2);
            for part in pieces(&mut output, a, b) {
                ctr.apply_keystream(part);
            }
            Outcome {
                output,
                succeeded: true,
            }
        }
        Mode::CbcCts => {
            let result = if run.decrypt {
                cbc_cts_decrypt(&cipher, run.iv, &mut output, CtsMode::Cs1)
            } else {
                cbc_cts_encrypt(&cipher, run.iv, &mut output, CtsMode::Cs1)
            };
            if result.is_err() {
                output.clear();
            }
            Outcome {
                output,
                succeeded: result.is_ok(),
            }
        }
        _ => oxi(cipher, run),
    }
}

/// `data` in three pieces: `a` bytes, `b` bytes, and the rest.
fn pieces(data: &mut [u8], a: usize, b: usize) -> [&mut [u8]; 3] {
    let (x, rest) = data.split_at_mut(a);
    let (y, z) = rest.split_at_mut(b);
    [x, y, z]
}

/// ECB as `openssl enc` runs it, from the block functions: PKCS#7 padding
/// unless `-nopad`; on decryption the last whole block is held back for the
/// padding check unless bytes follow it, and a partial block or bad padding
/// fails after the blocks before it are written.
fn ecb<const N: usize, C: BlockCipher<N>>(
    cipher: &C,
    input: &[u8],
    padding: Padding,
    decrypt: bool,
) -> Outcome {
    let padded = padding == Padding::Pkcs7;
    let mut data = input.to_vec();
    if !decrypt && padded {
        let pad = N - data.len() % N;
        data.resize(
            data.len() + pad,
            u8::try_from(pad).expect("pad fits a byte"),
        );
    }
    let whole = data.len() / N * N;
    let partial = data.len() != whole;
    data.truncate(whole);
    let (blocks, _) = data.as_chunks_mut::<N>();
    if decrypt {
        cipher.decrypt_blocks(blocks);
    } else {
        cipher.encrypt_blocks(blocks);
    }
    if !decrypt || !padded || partial || data.is_empty() {
        let succeeded = !partial && !(decrypt && padded && data.is_empty());
        return Outcome {
            output: data,
            succeeded,
        };
    }
    let pad = usize::from(data[whole - 1]);
    let valid =
        (1..=N).contains(&pad) && data[whole - pad..].iter().all(|&b| usize::from(b) == pad);
    data.truncate(if valid { whole - pad } else { whole - N });
    Outcome {
        output: data,
        succeeded: valid,
    }
}

/// Every mode of `modes` for one cipher, `name` as `enc` spells it
/// (`camellia-128`, `des-ede3`), against every oracle; `run` builds the
/// cipher from a key and runs oxi-ssl. Prints the count of runs per oracle.
fn compare<const N: usize>(
    name: &str,
    key_len: usize,
    modes: &[Mode],
    run: impl Fn(&[u8], &Run<'_, N>) -> Outcome,
) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let mut rng = TestRng(name.bytes().fold(0, |h, b| h * 31 + u64::from(b)));
        let (mut runs, mut failures) = (0, 0);
        for &mode in modes {
            let long: &[usize] = if mode == Mode::CbcCts {
                &CTS_LONG
            } else {
                &LONG
            };
            for len in (0..=3 * N).chain(long.iter().copied()) {
                let key = rng.bytes(key_len);
                let iv: [u8; N] = rng.bytes(N).try_into().expect("one block");
                let plaintext = rng.bytes(len);
                let noise = rng.bytes(len);
                let at = format!("{}: {name}-{}, {len} bytes", oracle.version, mode.suffix());
                let compare = |padding, decrypt, input: &[u8]| {
                    let mut args = vec![
                        format!("-{name}-{}", mode.suffix()),
                        "-K".into(),
                        to_hex(&key),
                    ];
                    if mode != Mode::Ecb {
                        args.extend(["-iv".into(), to_hex(&iv)]);
                    }
                    args.push("-nosalt".into());
                    if padding == Padding::None && mode.padded() {
                        args.push("-nopad".into());
                    }
                    if decrypt {
                        args.push("-d".into());
                    }
                    let expected = run_oracle(oracle, &args, input);
                    let this = Run {
                        mode,
                        padding,
                        decrypt,
                        iv: &iv,
                        input,
                    };
                    let actual = run(&key, &this);
                    let what = if decrypt { "decrypt" } else { "encrypt" };
                    if mode == Mode::CbcCts && input.is_empty() {
                        // enc never calls the cipher on empty input, so the
                        // oracle succeeds; the library refuses an input
                        // shorter than a block (docs/research/symm-modes.md).
                        assert_eq!(
                            expected,
                            Outcome {
                                output: Vec::new(),
                                succeeded: true
                            },
                            "{at}"
                        );
                        assert_eq!(
                            actual,
                            Outcome {
                                output: Vec::new(),
                                succeeded: false
                            },
                            "{at}"
                        );
                    } else {
                        assert_eq!(actual, expected, "{at}: {padding:?} {what}");
                    }
                    expected
                };
                let sealed = compare(Padding::Pkcs7, false, &plaintext);
                let opened = compare(Padding::Pkcs7, true, &sealed.output);
                runs += 2;
                if mode == Mode::CbcCts && len < N {
                    failures += usize::from(len > 0) * 2;
                    continue;
                }
                assert!(sealed.succeeded, "{at}: encryption failed");
                assert_eq!(opened.output, plaintext, "{at}: round trip");
                if mode.padded() {
                    let outcomes = [
                        compare(Padding::Pkcs7, true, &noise),
                        compare(Padding::None, false, &plaintext),
                        compare(Padding::None, true, &noise),
                    ];
                    runs += 3;
                    failures += outcomes.iter().filter(|o| !o.succeeded).count();
                }
            }
        }
        eprintln!(
            "{}: {runs} {name} runs match, {failures} of them failures",
            oracle.version
        );
    }
}

/// The oracle refuses `name` in enc with "AEAD ciphers not supported". The
/// input is more than a pipe holds, so the oracle always exits before it
/// has read it all.
fn refuses_aead(name: &str) {
    for oracle in &oracles() {
        let args = vec![
            format!("-{name}"),
            "-K".into(),
            "00".repeat(32),
            "-nosalt".into(),
        ];
        let outcome = run_oracle(oracle, &args, &[0; 1 << 20]);
        assert!(
            !outcome.succeeded && outcome.output.is_empty(),
            "{}: {name}",
            oracle.version
        );
    }
}

use Mode::{
    Cbc, CbcCts, Cfb as CfbFull, Cfb1 as CfbBit, Cfb8 as CfbByte, Ctr as CtrMode, Ecb,
    Ofb as OfbMode,
};

#[test]
fn des_ede3_matches_the_oracles() {
    let modes = [Ecb, Cbc, CfbFull, CfbBit, CfbByte, OfbMode];
    compare::<8>("des-ede3", 24, &modes, |key, run| {
        oxi(DesEde3::new(key.try_into().expect("24-byte key")), run)
    });
}

#[test]
fn des_ede_matches_the_oracles() {
    let modes = [Ecb, Cbc, CfbFull, OfbMode];
    compare::<8>("des-ede", 16, &modes, |key, run| {
        oxi(DesEde::new(key.try_into().expect("16-byte key")), run)
    });
}

const CAMELLIA_MODES: [Mode; 8] = [Ecb, Cbc, CfbFull, CfbBit, CfbByte, OfbMode, CtrMode, CbcCts];
const ARIA_MODES: [Mode; 7] = [Ecb, Cbc, CfbFull, CfbBit, CfbByte, OfbMode, CtrMode];

fn camellia(bits: usize) {
    let name = format!("camellia-{bits}");
    compare::<16>(&name, bits / 8, &CAMELLIA_MODES, |key, run| {
        oxi_wide(Camellia::new(key).expect("valid key"), run)
    });
}

fn aria(bits: usize) {
    let name = format!("aria-{bits}");
    compare::<16>(&name, bits / 8, &ARIA_MODES, |key, run| {
        oxi_wide(Aria::new(key).expect("valid key"), run)
    });
}

#[test]
fn camellia_128_matches_the_oracles() {
    camellia(128);
}

#[test]
fn camellia_192_matches_the_oracles() {
    camellia(192);
}

#[test]
fn camellia_256_matches_the_oracles() {
    camellia(256);
}

#[test]
fn aria_128_matches_the_oracles() {
    aria(128);
}

#[test]
fn aria_192_matches_the_oracles() {
    aria(192);
}

#[test]
fn aria_256_matches_the_oracles() {
    aria(256);
}

#[test]
fn enc_refuses_aria_gcm_and_ccm() {
    for bits in [128, 192, 256] {
        refuses_aead(&format!("aria-{bits}-gcm"));
        refuses_aead(&format!("aria-{bits}-ccm"));
    }
}

/// The oracles neither check a Triple DES key's parity bits nor refuse the
/// weak and semi-weak keys of SP 800-67 §3.3.2 or a key whose parts repeat,
/// and neither does oxi-ssl: each key encrypts as the oracles do, and a key
/// with every parity bit flipped encrypts as the key itself.
#[test]
fn des_ede3_keeps_weak_keys_and_ignores_parity_as_the_oracles_do() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let parts = [
        "0101010101010101",
        "fefefefefefefefe",
        "e0e0e0e0f1f1f1f1",
        "1f1f1f1f0e0e0e0e",
        "011f011f010e010e",
        "1f011f010e010e01",
        "0000000000000000",
        "0123456789abcdef",
    ];
    let mut rng = TestRng(0xde5);
    let plaintext = rng.bytes(24);
    let mut keys: Vec<String> = parts.iter().map(|p| p.repeat(3)).collect();
    keys.push(format!("{}{}{}", parts[7], parts[7], parts[2]));
    keys.push(format!("{}{}{}", parts[4], parts[5], parts[4]));
    let random = rng.bytes(24);
    keys.push(to_hex(&random));
    keys.push(to_hex(&random.iter().map(|b| b ^ 1).collect::<Vec<u8>>()));
    for oracle in &oracles {
        let mut outputs = Vec::new();
        for key in &keys {
            let args = vec![
                "-des-ede3-ecb".into(),
                "-K".into(),
                key.clone(),
                "-nosalt".into(),
                "-nopad".into(),
            ];
            let expected = run_oracle(oracle, &args, &plaintext);
            let bytes: [u8; 24] = oxi_ssl_conformance::hex(key)
                .expect("hex")
                .try_into()
                .expect("24 bytes");
            let mut blocks = plaintext.clone();
            DesEde3::new(&bytes).encrypt_blocks(blocks.as_chunks_mut::<8>().0);
            assert!(expected.succeeded, "{}: {key}", oracle.version);
            assert_eq!(blocks, expected.output, "{}: {key}", oracle.version);
            outputs.push(blocks);
        }
        // The last two keys differ only in their parity bits.
        assert_eq!(outputs[outputs.len() - 1], outputs[outputs.len() - 2]);
        eprintln!("{}: {} Triple DES keys match", oracle.version, keys.len());
    }
}
