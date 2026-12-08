//! Differential tests of the `oxi-ssl enc` command against the `openssl`
//! oracles.
//!
//! Encrypting under a passphrase draws a fresh salt each run, so those
//! outputs cannot be recorded in the corpus (rust/app-cases/); here each
//! side's ciphertext is decrypted by the other, for every cipher, every key
//! derivation, and every passphrase source, raw and in base64. What is fixed
//! (a key and IV in hex, or a salt given with `-S`) must come out byte for
//! byte as the oracle writes it, error lines and exit status included. The
//! `-kfile` failures whose error stack sits between two readable lines, and
//! a spread of small base64 inputs, malformed ones included, are compared
//! here too.
//!
//! The binary is built as in cli_dgst.rs: `CARGO_BIN_EXE_oxi-ssl` exists
//! only for tests of the package that owns it.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl_conformance::Oracle;
use oxi_ssl_conformance::{ChildDeadline, CommandDeadline};

/// Every cipher `enc` runs, with its key length and whether it takes an IV:
/// AES, ChaCha20, ARIA, Camellia, and Triple DES with three keys and two,
/// AES and Camellia with ciphertext stealing, and AES's key wraps, whose IV
/// is the integrity check value. Triple DES's key wrap draws an IV of its
/// own, so `triple_des_key_wrap_passes_both_ways` tests it.
const CIPHERS: &[(&str, usize, bool)] = &[
    ("aes-128-cbc", 16, true),
    ("aes-192-cbc", 24, true),
    ("aes-256-cbc", 32, true),
    ("aes-128-ecb", 16, false),
    ("aes-192-ecb", 24, false),
    ("aes-256-ecb", 32, false),
    ("aes-128-ctr", 16, true),
    ("aes-192-ctr", 24, true),
    ("aes-256-ctr", 32, true),
    ("chacha20", 32, true),
    ("aria-128-cbc", 16, true),
    ("aria-128-ecb", 16, false),
    ("aria-128-ctr", 16, true),
    ("aria-128-cfb", 16, true),
    ("aria-128-cfb1", 16, true),
    ("aria-128-cfb8", 16, true),
    ("aria-128-ofb", 16, true),
    ("aria-192-cbc", 24, true),
    ("aria-192-ecb", 24, false),
    ("aria-192-ctr", 24, true),
    ("aria-192-cfb", 24, true),
    ("aria-192-cfb1", 24, true),
    ("aria-192-cfb8", 24, true),
    ("aria-192-ofb", 24, true),
    ("aria-256-cbc", 32, true),
    ("aria-256-ecb", 32, false),
    ("aria-256-ctr", 32, true),
    ("aria-256-cfb", 32, true),
    ("aria-256-cfb1", 32, true),
    ("aria-256-cfb8", 32, true),
    ("aria-256-ofb", 32, true),
    ("camellia-128-cbc", 16, true),
    ("camellia-128-ecb", 16, false),
    ("camellia-128-ctr", 16, true),
    ("camellia-128-cfb", 16, true),
    ("camellia-128-cfb1", 16, true),
    ("camellia-128-cfb8", 16, true),
    ("camellia-128-ofb", 16, true),
    ("camellia-192-cbc", 24, true),
    ("camellia-192-ecb", 24, false),
    ("camellia-192-ctr", 24, true),
    ("camellia-192-cfb", 24, true),
    ("camellia-192-cfb1", 24, true),
    ("camellia-192-cfb8", 24, true),
    ("camellia-192-ofb", 24, true),
    ("camellia-256-cbc", 32, true),
    ("camellia-256-ecb", 32, false),
    ("camellia-256-ctr", 32, true),
    ("camellia-256-cfb", 32, true),
    ("camellia-256-cfb1", 32, true),
    ("camellia-256-cfb8", 32, true),
    ("camellia-256-ofb", 32, true),
    ("des-ede3-cbc", 24, true),
    ("des-ede3", 24, false),
    ("des-ede3-cfb", 24, true),
    ("des-ede3-cfb1", 24, true),
    ("des-ede3-cfb8", 24, true),
    ("des-ede3-ofb", 24, true),
    ("des-ede-cbc", 16, true),
    ("des-ede", 16, false),
    ("des-ede-cfb", 16, true),
    ("des-ede-ofb", 16, true),
    ("aes-128-cfb", 16, true),
    ("aes-192-cfb1", 24, true),
    ("aes-256-cfb8", 32, true),
    ("aes-128-ofb", 16, true),
    ("aes-256-ofb", 32, true),
    ("aes-128-cbc-cts", 16, true),
    ("aes-256-cbc-cts", 32, true),
    ("camellia-192-cbc-cts", 24, true),
    ("aes128-wrap", 16, true),
    ("aes256-wrap", 32, true),
    ("aes192-wrap-pad", 24, true),
    ("aes-128-wrap-inv", 16, true),
    ("aes-256-wrap-pad-inv", 32, true),
];

/// The key derivations: the legacy one over the default and another
/// digest, and PBKDF2 by `-pbkdf2` and by `-iter`, with other digests and
/// a longer salt.
const DERIVATIONS: &[&[&str]] = &[
    &[],
    &["-md", "sha1"],
    &["-pbkdf2"],
    &["-iter", "1000", "-md", "sha512"],
    &["-pbkdf2", "-saltlen", "16", "-md", "sha3-256"],
];

const PASSPHRASE: &str = "correct horse battery";

/// Where the passphrase comes from.
#[derive(Clone, Copy, Debug)]
enum Source {
    Pass,
    Env,
    File,
    Stdin,
    Fd0,
    K,
    Kfile,
    Prompt,
}

const SOURCES: &[Source] = &[
    Source::Pass,
    Source::Env,
    Source::File,
    Source::Stdin,
    Source::Fd0,
    Source::K,
    Source::Kfile,
    Source::Prompt,
];

impl Source {
    /// The options that name the source, and what stdin holds for it.
    fn args(self, encrypt: bool) -> (Vec<&'static str>, String) {
        let line = format!("{PASSPHRASE}\n");
        match self {
            Self::Pass => (vec!["-pass", "pass:correct horse battery"], String::new()),
            Self::Env => (vec!["-pass", "env:ENC_PASSPHRASE"], String::new()),
            Self::File => (vec!["-pass", "file:pass.txt"], String::new()),
            Self::Stdin => (vec!["-pass", "stdin"], line),
            Self::Fd0 => (vec!["-pass", "fd:0"], line),
            Self::K => (vec!["-k", PASSPHRASE], String::new()),
            Self::Kfile => (vec!["-kfile", "pass.txt"], String::new()),
            Self::Prompt if encrypt => (Vec::new(), format!("{line}{line}")),
            Self::Prompt => (Vec::new(), line),
        }
    }
}

/// The `oxi-ssl` binary, built on first use.
fn oxi_ssl() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .unwrap_or_else(|| panic!("{}: no target folder", env!("CARGO_TARGET_TMPDIR")));
        // The test runs from somewhere under the folder of its profile, as
        // <target>/debug/deps/ or <target>/debug/build/, by cargo version.
        let exe = std::env::current_exe().unwrap_or_else(|err| panic!("current_exe: {err}"));
        let dir = exe
            .ancestors()
            .find(|dir| dir.parent() == Some(target))
            .unwrap_or_else(|| panic!("{} is not under {}", exe.display(), target.display()));
        // `cargo test` builds with the test profile into `debug`.
        let profile = match dir.file_name().and_then(OsStr::to_str) {
            Some("debug") | None => "test",
            Some(other) => other,
        };
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--profile", profile])
            .args(["-p", "oxi-ssl-cli", "--bin", "oxi-ssl"])
            .status_within(oxi_ssl_conformance::BUILD_DEADLINE)
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

/// A folder of its own for one test, removed when it is dropped. Its name
/// carries the process id and a count, so runs that overlap never share
/// one. It holds the plaintexts and the passphrase file.
struct Bench(PathBuf);

impl std::ops::Deref for Bench {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `len` bytes that are not all alike, from a counter run through a
/// multiplier.
fn data(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

impl Bench {
    fn new(name: &str) -> Self {
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let count = MADE.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("cli_enc")
            .join(format!("{name}-{}-{count}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        let bench = Self(dir);
        bench.write("pass.txt", format!("{PASSPHRASE}\n").as_bytes());
        for len in [0, 1, 15, 16, 17, 1000] {
            bench.write(&format!("plain{len}.bin"), &data(len));
        }
        bench
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.join(name);
        fs::write(&path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    }

    fn read(&self, name: &str) -> Vec<u8> {
        let path = self.join(name);
        fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
    }

    /// Runs `binary` here with `stdin`.
    fn run(&self, binary: &Path, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(binary)
            .current_dir(&self.0)
            .args(args)
            .env("OPENSSL_CONF", "/dev/null")
            .env("ENC_PASSPHRASE", PASSPHRASE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(stdin.as_bytes());
        }
        child
            .wait_with_output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", binary.display()))
    }

    /// Runs `binary` and fails the test unless it succeeds.
    fn ok(&self, binary: &Path, args: &[&str], stdin: &str) -> Output {
        let output = self.run(binary, args, stdin);
        assert!(
            output.status.success(),
            "{} {args:?}: {}",
            binary.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }
}

/// Runs `check` against every oracle, or skips on stderr when there is none.
fn for_each_oracle(test: &str, check: impl Fn(&Oracle) -> usize) {
    let oracles = oxi_ssl_conformance::oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let compared = check(oracle);
        println!("{test}: {}: {compared} comparisons", oracle.version);
        assert!(compared > 0, "{test}: {} compared nothing", oracle.version);
    }
}

/// Encrypts `plain` with `encrypter`, decrypts the result with
/// `decrypter`, and checks the plaintext comes back. Both get `extra`; the
/// passphrase comes from `source`.
fn round_trip(
    bench: &Bench,
    (encrypter, decrypter): (&Path, &Path),
    cipher: &str,
    extra: &[&str],
    source: Source,
    plain: &str,
) {
    let cipher = format!("-{cipher}");
    let (pass, stdin) = source.args(true);
    let mut args = vec!["enc", "-e", &cipher, "-in", plain, "-out", "sealed.bin"];
    args.extend_from_slice(extra);
    args.extend_from_slice(&pass);
    bench.ok(encrypter, &args, &stdin);
    let (pass, stdin) = source.args(false);
    let mut args = vec![
        "enc",
        "-d",
        &cipher,
        "-in",
        "sealed.bin",
        "-out",
        "opened.bin",
    ];
    args.extend_from_slice(extra);
    args.extend_from_slice(&pass);
    bench.ok(decrypter, &args, &stdin);
    assert_eq!(
        bench.read("opened.bin"),
        bench.read(plain),
        "{} then {}: {cipher} {extra:?} {source:?}",
        encrypter.display(),
        decrypter.display()
    );
}

/// oxi-ssl encrypting for the oracle, then the oracle for oxi-ssl.
fn both_ways(oracle: &Oracle) -> [(&Path, &Path); 2] {
    [(oxi_ssl(), &oracle.path), (&oracle.path, oxi_ssl())]
}

#[test]
fn every_cipher_and_derivation_passes_both_ways() {
    for_each_oracle("enc ciphers and derivations", |oracle| {
        let bench = Bench::new("derivations");
        let mut compared = 0;
        for (cipher, _, _) in CIPHERS {
            for derivation in DERIVATIONS {
                for sides in both_ways(oracle) {
                    round_trip(
                        &bench,
                        sides,
                        cipher,
                        derivation,
                        Source::Pass,
                        "plain1000.bin",
                    );
                    compared += 1;
                }
            }
        }
        compared
    });
}

#[test]
fn every_passphrase_source_passes_both_ways() {
    for_each_oracle("enc passphrase sources", |oracle| {
        let bench = Bench::new("sources");
        let mut compared = 0;
        for cipher in ["aes-256-cbc", "aes-128-ctr", "chacha20"] {
            for &source in SOURCES {
                for derivation in [&[][..], &["-pbkdf2"][..]] {
                    for sides in both_ways(oracle) {
                        round_trip(&bench, sides, cipher, derivation, source, "plain17.bin");
                        compared += 1;
                    }
                }
            }
        }
        compared
    });
}

/// Base64 output, in lines and on one line, and the empty and one-block
/// plaintexts.
#[test]
fn base64_and_short_plaintexts_pass_both_ways() {
    for_each_oracle("enc base64", |oracle| {
        let bench = Bench::new("base64");
        let mut compared = 0;
        for (cipher, _, _) in CIPHERS {
            for extra in [&["-a"][..], &["-a", "-A"], &["-base64", "-pbkdf2"]] {
                for plain in ["plain0.bin", "plain16.bin", "plain1000.bin"] {
                    for sides in both_ways(oracle) {
                        round_trip(&bench, sides, cipher, extra, Source::Pass, plain);
                        compared += 1;
                    }
                }
            }
        }
        compared
    });
}

/// The error lines, with the oracle's error stack taken out.
fn readable(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter(|line| !line.contains(":error:"))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Runs `args` with both binaries and checks the exit status, stdout byte
/// for byte, the readable error lines, and `out.bin` when one is written.
fn same(bench: &Bench, oracle: &Oracle, args: &[&str], stdin: &str) {
    let _ = fs::remove_file(bench.join("out.bin"));
    let theirs = bench.run(&oracle.path, args, stdin);
    let their_file = fs::read(bench.join("out.bin")).ok();
    let _ = fs::remove_file(bench.join("out.bin"));
    let ours = bench.run(oxi_ssl(), args, stdin);
    let our_file = fs::read(bench.join("out.bin")).ok();
    assert_eq!(
        (
            ours.status.code(),
            &ours.stdout,
            readable(&ours.stderr),
            our_file
        ),
        (
            theirs.status.code(),
            &theirs.stdout,
            readable(&theirs.stderr),
            their_file
        ),
        "{}: {args:?}",
        oracle.version
    );
}

/// What a fixed key and IV, or a fixed salt, give: the same bytes and the
/// same lines as the oracle's, for every cipher and plaintext length,
/// padded or not, raw or in base64, encrypting and decrypting.
#[test]
fn fixed_keys_and_salts_give_the_oracles_bytes() {
    for_each_oracle("enc fixed keys and salts", |oracle| {
        let bench = Bench::new("fixed");
        let mut compared = 0;
        let iv = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
        for &(cipher, key_len, has_iv) in CIPHERS {
            let cipher = format!("-{cipher}");
            let key: String = (0..key_len).map(|i| format!("{i:02x}")).collect();
            let mut raw = vec!["-K", key.as_str()];
            if has_iv {
                raw.extend(["-iv", iv]);
            }
            let modes: [Vec<&str>; 7] = [
                raw.clone(),
                [raw.as_slice(), &["-nopad"]].concat(),
                [raw.as_slice(), &["-a"]].concat(),
                [raw.as_slice(), &["-a", "-A", "-p", "-nosalt"]].concat(),
                vec!["-k", PASSPHRASE, "-S", "0102030405060708", "-p"],
                vec![
                    "-pbkdf2", "-iter", "100", "-k", PASSPHRASE, "-S", "0102", "-p",
                ],
                vec!["-md", "sha384", "-k", PASSPHRASE, "-nosalt", "-a"],
            ];
            for mode in &modes {
                for len in [0, 1, 15, 16, 17, 1000] {
                    let plain = format!("plain{len}.bin");
                    let mut args = vec!["enc", cipher.as_str(), "-in", plain.as_str()];
                    args.extend_from_slice(mode);
                    same(&bench, oracle, &args, "");
                    // The oracle's ciphertext decrypts the same way.
                    let seal: Vec<&str> = args.iter().copied().filter(|&opt| opt != "-p").collect();
                    let sealed = bench.run(&oracle.path, &seal, "");
                    compared += 1;
                    if !sealed.status.success() {
                        continue;
                    }
                    let sealed = sealed.stdout;
                    bench.write("sealed.bin", &sealed);
                    let mut back = vec![
                        "enc",
                        "-d",
                        cipher.as_str(),
                        "-in",
                        "sealed.bin",
                        "-out",
                        "out.bin",
                    ];
                    back.extend_from_slice(mode);
                    same(&bench, oracle, &back, "");
                    compared += 1;
                }
            }
        }
        compared
    });
}

/// `-kfile` naming a file that does not open: the oracle prints its error
/// stack between the reason and the usage hint, which the corpus's
/// normalizers leave in place, so the readable lines are compared here.
#[test]
fn kfile_failures_match_the_oracles() {
    for_each_oracle("enc -kfile failures", |oracle| {
        let bench = Bench::new("kfile");
        let lines: &[&[&str]] = &[
            &[
                "enc",
                "-aes-128-cbc",
                "-kfile",
                "missing.txt",
                "-in",
                "pass.txt",
            ],
            &["enc", "-bogus", "-kfile", "missing.txt", "-bogus2"],
            &["aes-128-cbc", "-kfile", "missing.txt"],
            &["enc", "-aes-128-cbc", "-kfile", ".", "-in", "pass.txt"],
        ];
        for args in lines {
            same(&bench, oracle, args, "");
        }
        lines.len()
    });
}

/// A small deterministic generator for the base64 inputs.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }
}

/// Base64 text of under 1 KiB built from symbols, line breaks, white
/// space, padding, `-`, and bytes that are no base64 at all.
fn base64_input(rng: &mut Lcg) -> Vec<u8> {
    const SYMBOLS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const ODD: &[&[u8]] = &[
        b"=",
        b"==",
        b"-",
        b"---",
        b"!",
        b".",
        b"\x0c",
        b"\x0b",
        b"#",
        b" ",
        b"\t",
        b"\r",
        b"\r\n",
        b"-----BEGIN X-----\n",
        b"hello world\n",
        b"\n\n",
    ];
    let mut out = Vec::new();
    let parts = [1, 3, 10, 20][rng.below(4)];
    for _ in 0..parts {
        match rng.below(10) {
            0..=5 => {
                let len = [1, 3, 4, 8, 16, 63, 64, 65, 100][rng.below(9)];
                out.extend((0..len).map(|_| SYMBOLS[rng.below(SYMBOLS.len())]));
            }
            6 | 7 => out.push(b'\n'),
            _ => out.extend_from_slice(ODD[rng.below(ODD.len())]),
        }
    }
    if rng.below(10) < 7 {
        out.push(b'\n');
    }
    out.truncate(1000);
    out
}

#[test]
fn base64_decoding_matches_the_oracles() {
    for_each_oracle("enc -d -a", |oracle| {
        let bench = Bench::new("decode");
        let mut rng = Lcg(2026);
        let mut compared = 0;
        for _ in 0..300 {
            let input = base64_input(&mut rng);
            bench.write("in.b64", &input);
            for args in [
                &["enc", "-d", "-a", "-in", "in.b64"][..],
                &["enc", "-d", "-a", "-A", "-in", "in.b64"],
            ] {
                let theirs = bench.run(&oracle.path, args, "");
                let ours = bench.run(oxi_ssl(), args, "");
                assert_eq!(
                    (ours.status.code(), &ours.stdout),
                    (theirs.status.code(), &theirs.stdout),
                    "{}: {args:?} on {:?}",
                    oracle.version,
                    String::from_utf8_lossy(&input)
                );
                compared += 1;
            }
        }
        compared
    });
}

/// What `-p` and `-P` print around a random salt: `-P` writes no header
/// and nothing else to the output, and `-p` writes the header first, both
/// as the oracle does. The values are random, so only their shape is
/// compared.
#[test]
fn printing_keys_with_a_random_salt_matches_the_oracles() {
    for_each_oracle("enc -p and -P", |oracle| {
        let bench = Bench::new("print");
        let shape = |bytes: &[u8]| -> String {
            String::from_utf8_lossy(bytes)
                .chars()
                .map(|c| if c.is_ascii_hexdigit() { 'h' } else { c })
                .collect()
        };
        let mut compared = 0;
        for (args, file) in [
            (&["-P", "-out", "out.bin"][..], true),
            (&["-P"][..], false),
            (&["-p", "-in", "plain0.bin", "-out", "out.bin"][..], true),
        ] {
            let mut line = vec!["enc", "-aes-128-cbc", "-k", PASSPHRASE];
            line.extend_from_slice(args);
            let _ = fs::remove_file(bench.join("out.bin"));
            let theirs = bench.ok(&oracle.path, &line, "");
            let their_file = fs::read(bench.join("out.bin")).ok();
            let _ = fs::remove_file(bench.join("out.bin"));
            let ours = bench.ok(oxi_ssl(), &line, "");
            let our_file = fs::read(bench.join("out.bin")).ok();
            assert_eq!(
                shape(&ours.stdout),
                shape(&theirs.stdout),
                "{}: {line:?}",
                oracle.version
            );
            assert_eq!(
                our_file
                    .as_ref()
                    .map(|bytes| (bytes.len(), bytes.get(..8).map(<[u8]>::to_vec))),
                their_file
                    .as_ref()
                    .map(|bytes| (bytes.len(), bytes.get(..8).map(<[u8]>::to_vec))),
                "{}: {line:?}",
                oracle.version
            );
            assert_eq!(our_file.is_some(), file, "{line:?}");
            compared += 1;
        }
        compared
    });
}

/// Decrypting what no encryption writes: nothing, 15 and 17 bytes, which
/// are part of a block or a block and more, and nothing again without
/// padding, under every cipher. The oracle writes every whole block before
/// the bytes that fail.
#[test]
fn short_ciphertexts_fail_as_the_oracles_do() {
    for_each_oracle("enc short ciphertexts", |oracle| {
        let bench = Bench::new("short");
        let iv = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
        let mut compared = 0;
        for &(cipher, key_len, has_iv) in CIPHERS {
            let cipher = format!("-{cipher}");
            let key: String = (0..key_len).map(|i| format!("{i:02x}")).collect();
            for (plain, nopad) in [
                ("plain0.bin", false),
                ("plain15.bin", false),
                ("plain17.bin", false),
                ("plain0.bin", true),
            ] {
                let mut args = vec![
                    "enc",
                    "-d",
                    cipher.as_str(),
                    "-K",
                    key.as_str(),
                    "-in",
                    plain,
                    "-out",
                    "out.bin",
                ];
                if has_iv {
                    args.extend(["-iv", iv]);
                }
                if nopad {
                    args.push("-nopad");
                }
                same(&bench, oracle, &args, "");
                compared += 1;
            }
        }
        compared
    });
}

/// Triple DES's key wrap draws its IV at random, so what each side wraps
/// the other unwraps, under a key in hex and under a passphrase, for keys
/// of one block, three blocks, and more than one of the oracle's 8,192-byte
/// pieces, which 4.1.1 wraps one at a time. What the oracle cannot unwrap,
/// a short or tampered wrapping, fails alike on both sides.
#[test]
fn triple_des_key_wrap_passes_both_ways() {
    for_each_oracle("enc -des3-wrap", |oracle| {
        let bench = Bench::new("des3-wrap");
        let key = "000102030405060708090a0b0c0d0e0f1011121314151617";
        // 3.5.10 cuts its pieces shorter, so only 4.1.1 is held to its
        // pieces past 8,192 bytes.
        let lengths: &[usize] = if oracle.version.starts_with("OpenSSL 4.1") {
            &[8, 24, 1000, 8176, 20000]
        } else {
            &[8, 24, 1000]
        };
        let mut compared = 0;
        for &len in lengths {
            bench.write("plain.bin", &data(len));
            for keying in [
                &["-K", key][..],
                &["-k", PASSPHRASE, "-S", "0102030405060708"],
            ] {
                for (wrapper, unwrapper) in both_ways(oracle) {
                    let mut args = vec![
                        "enc",
                        "-des3-wrap",
                        "-bufsize",
                        "100000",
                        "-in",
                        "plain.bin",
                        "-out",
                        "sealed.bin",
                    ];
                    args.extend_from_slice(keying);
                    bench.ok(wrapper, &args, "");
                    assert_eq!(
                        bench.read("sealed.bin").len(),
                        len + 16 * len.div_ceil(8192),
                        "{}: {len}",
                        wrapper.display()
                    );
                    let mut back = vec![
                        "enc",
                        "-d",
                        "-des3-wrap",
                        "-bufsize",
                        "100000",
                        "-in",
                        "sealed.bin",
                        "-out",
                        "opened.bin",
                    ];
                    back.extend_from_slice(keying);
                    let opened = bench.run(unwrapper, &back, "");
                    if len + 16 <= 8192 {
                        assert!(opened.status.success(), "{}: {len}", unwrapper.display());
                        assert_eq!(bench.read("opened.bin"), data(len), "{len}");
                    }
                    // Both unwrap the same wrapping alike, pieces and all.
                    let mut flat = back.clone();
                    if let Some(out) = flat.iter_mut().find(|arg| **arg == "opened.bin") {
                        *out = "out.bin";
                    }
                    same(&bench, oracle, &flat, "");
                    compared += 2;
                }
            }
        }
        let mut sealed = bench.read("sealed.bin");
        sealed.truncate(16);
        bench.write("short.bin", &sealed);
        same(
            &bench,
            oracle,
            &[
                "enc",
                "-d",
                "-des3-wrap",
                "-K",
                key,
                "-in",
                "short.bin",
                "-out",
                "out.bin",
            ],
            "",
        );
        compared + 1
    });
}
