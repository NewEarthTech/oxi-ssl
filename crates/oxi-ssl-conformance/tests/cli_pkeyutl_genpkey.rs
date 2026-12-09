//! Round trips of `pkeyutl` RSA encryption and RSASVE, and of `genpkey
//! -genparam` and `-paramfile`, with the `openssl` oracles.
//!
//! OAEP and PKCS#1 v1.5 ciphertexts, RSASVE encapsulations, and parameters
//! made from fresh randomness cannot match the oracle byte for byte, so
//! these tests pass them across instead: what one side makes, the other
//! reads and accepts, in both directions. The corpus in rust/app-cases/
//! records the fixed forms: decryptions of fixed ciphertexts, the refusals,
//! group parameters, and DHX parameters from a given seed.
//!
//! The binary is built as in cli_keys.rs: `CARGO_BIN_EXE_oxi-ssl` exists
//! only for tests of the package that owns it.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl_conformance::{ChildDeadline, CommandDeadline, Oracle, oracles, send_input};

/// The `oxi-ssl` binary, built on first use.
fn oxi_ssl() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .unwrap_or_else(|| panic!("{}: no target folder", env!("CARGO_TARGET_TMPDIR")));
        let exe = std::env::current_exe().unwrap_or_else(|err| panic!("current_exe: {err}"));
        let dir = exe
            .ancestors()
            .find(|dir| dir.parent() == Some(target))
            .unwrap_or_else(|| panic!("{} is not under {}", exe.display(), target.display()));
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

/// The corpus's key fixtures.
fn keys_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rust")
        .join("app-cases")
        .join("files")
        .join("keys")
}

/// A folder of its own for one test and one oracle, holding the RSA key
/// and the message, removed when the test is done with it.
struct Bench {
    dir: PathBuf,
}

static BENCHES: AtomicUsize = AtomicUsize::new(0);

impl Bench {
    fn new(test: &str) -> Self {
        let count = BENCHES.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("cli_pkeyutl_genpkey")
            .join(format!("{test}-{}-{count}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        }
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        for name in ["RSA.pem", "RSA.pub", "msg.txt"] {
            fs::copy(keys_dir().join(name), dir.join(name))
                .unwrap_or_else(|err| panic!("{name}: {err}"));
        }
        Self { dir }
    }

    fn read(&self, name: &str) -> Vec<u8> {
        let path = self.dir.join(name);
        fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
    }

    /// Runs `binary` in the folder with `args` and no configuration file,
    /// after removing the files it is told to write.
    fn run(&self, binary: &Path, args: &[&str]) -> Output {
        for pair in args.windows(2) {
            if matches!(pair[0], "-out" | "-secret" | "-outpubkey") {
                let _ = fs::remove_file(self.dir.join(pair[1]));
            }
        }
        Command::new(binary)
            .current_dir(&self.dir)
            .env("OPENSSL_CONF", "/dev/null")
            .args(args)
            .output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", binary.display()))
    }

    /// Runs `binary` and fails the test unless it exits 0.
    fn ok(&self, binary: &Path, args: &[&str]) -> Output {
        let output = self.run(binary, args);
        assert!(
            output.status.success(),
            "{} {args:?}: {}",
            binary.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// oxi-ssl and the oracle, in both orders: the maker first.
fn both_ways(oracle: &Oracle) -> [(PathBuf, PathBuf); 2] {
    let oxi = oxi_ssl().to_path_buf();
    [
        (oxi.clone(), oracle.path.clone()),
        (oracle.path.clone(), oxi),
    ]
}

/// The encryption settings each round trip runs, one `-pkeyopt` list each.
const CIPHER_SETTINGS: &[&[&str]] = &[
    &[],
    &["rsa_padding_mode:pkcs1"],
    &["rsa_padding_mode:oaep"],
    &[
        "rsa_padding_mode:oaep",
        "rsa_oaep_md:sha256",
        "rsa_mgf1_md:sha1",
        "rsa_oaep_label:0102030405",
    ],
    &[
        "rsa_padding_mode:oaep",
        "rsa_oaep_md:sha512",
        "rsa_mgf1_md:sha3-256",
    ],
    &["rsa_padding_mode:oaep", "digest:sha384"],
    &["rsa_padding_mode:oaep", "rsa_oaep_md:keccak-256"],
];

fn with_pkeyopts<'a>(args: &[&'a str], settings: &[&'a str]) -> Vec<&'a str> {
    let mut all = args.to_vec();
    for setting in settings {
        all.extend(["-pkeyopt", setting]);
    }
    all
}

#[test]
fn rsa_encryption_round_trips_with_each_oracle() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP rsa_encryption_round_trips_with_each_oracle: no oracle installed");
        return;
    }
    let mut trips = 0;
    for oracle in &oracles {
        let bench = Bench::new("encrypt");
        for (maker, taker) in both_ways(oracle) {
            for settings in CIPHER_SETTINGS {
                let encrypt = with_pkeyopts(
                    &[
                        "pkeyutl", "-encrypt", "-pubin", "-inkey", "RSA.pub", "-in", "msg.txt",
                        "-out", "ct.bin",
                    ],
                    settings,
                );
                bench.ok(&maker, &encrypt);
                let decrypt = with_pkeyopts(
                    &[
                        "pkeyutl", "-decrypt", "-inkey", "RSA.pem", "-in", "ct.bin", "-out",
                        "pt.txt",
                    ],
                    settings,
                );
                bench.ok(&taker, &decrypt);
                assert_eq!(bench.read("pt.txt"), bench.read("msg.txt"), "{settings:?}");
                trips += 1;
            }
        }
    }
    assert_eq!(trips, oracles.len() * 2 * CIPHER_SETTINGS.len());
}

#[test]
fn rsasve_round_trips_with_each_oracle() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP rsasve_round_trips_with_each_oracle: no oracle installed");
        return;
    }
    for oracle in &oracles {
        let bench = Bench::new("rsasve");
        for (maker, taker) in both_ways(oracle) {
            bench.ok(
                &maker,
                &[
                    "pkeyutl", "-encap", "-pubin", "-inkey", "RSA.pub", "-out", "ct.bin",
                    "-secret", "ss.bin",
                ],
            );
            bench.ok(
                &taker,
                &[
                    "pkeyutl", "-decap", "-inkey", "RSA.pem", "-in", "ct.bin", "-secret", "ss2.bin",
                ],
            );
            assert_eq!(bench.read("ss.bin").len(), 256);
            assert_eq!(bench.read("ss.bin"), bench.read("ss2.bin"));
        }
    }
}

/// The `genpkey -genparam` settings each round trip makes parameters with:
/// DH safe primes and DHX parameters by both of FIPS 186's methods.
const PARAMGEN: &[(&str, &[&str])] = &[
    ("DH", &["pbits:512"]),
    ("DH", &["pbits:512", "safeprime-generator:5"]),
    ("DH", &["pbits:576", "safeprime-generator:3"]),
    ("DHX", &["pbits:1024", "qbits:160"]),
    ("DHX", &["pbits:1024", "qbits:256"]),
    ("DHX", &["type:fips186_4", "pbits:1024", "qbits:160"]),
    (
        "DHX",
        &["type:fips186_4", "pbits:1024", "qbits:160", "gindex:7"],
    ),
    ("DHX", &["type:fips186_4", "pbits:2048", "qbits:224"]),
];

/// New parameters from either side pass the other's `pkeyparam -check`,
/// and a DH safe prime the oracle's `dhparam -check` too; each side makes
/// a key on the other's parameters, and the two keys agree a secret.
#[test]
fn generated_parameters_validate_and_agree_both_ways() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP generated_parameters_validate_and_agree_both_ways: no oracle installed");
        return;
    }
    let mut trips = 0;
    for oracle in &oracles {
        let bench = Bench::new("paramgen");
        for (maker, taker) in both_ways(oracle) {
            for (algorithm, settings) in PARAMGEN {
                let generate = with_pkeyopts(
                    &[
                        "genpkey",
                        "-genparam",
                        "-algorithm",
                        algorithm,
                        "-out",
                        "params.pem",
                    ],
                    settings,
                );
                bench.ok(&maker, &generate);
                for side in [&maker, &taker] {
                    let checked = bench.ok(
                        side,
                        &["pkeyparam", "-in", "params.pem", "-check", "-noout"],
                    );
                    assert_eq!(
                        String::from_utf8_lossy(&checked.stdout),
                        "Parameters are valid\n",
                        "{algorithm} {settings:?}"
                    );
                }
                if *algorithm == "DH" {
                    // 3.5.10 says it on stderr, 4.1.1 on stdout.
                    let checked = bench.run(
                        &oracle.path,
                        &["dhparam", "-in", "params.pem", "-check", "-noout"],
                    );
                    let said = [checked.stdout, checked.stderr].concat();
                    let said = String::from_utf8_lossy(&said);
                    assert!(said.contains("appear to be ok"), "{settings:?}: {said}");
                }
                bench.ok(
                    &maker,
                    &["genpkey", "-paramfile", "params.pem", "-out", "a.pem"],
                );
                bench.ok(
                    &taker,
                    &["genpkey", "-paramfile", "params.pem", "-out", "b.pem"],
                );
                bench.ok(
                    &taker,
                    &["pkey", "-in", "a.pem", "-pubout", "-out", "a.pub"],
                );
                bench.ok(
                    &maker,
                    &["pkey", "-in", "b.pem", "-pubout", "-out", "b.pub"],
                );
                bench.ok(
                    &maker,
                    &[
                        "pkeyutl", "-derive", "-inkey", "a.pem", "-peerkey", "b.pub", "-out",
                        "ab.bin",
                    ],
                );
                bench.ok(
                    &taker,
                    &[
                        "pkeyutl", "-derive", "-inkey", "b.pem", "-peerkey", "a.pub", "-out",
                        "ba.bin",
                    ],
                );
                assert_eq!(
                    bench.read("ab.bin"),
                    bench.read("ba.bin"),
                    "{algorithm} {settings:?}"
                );
                trips += 1;
            }
        }
    }
    assert_eq!(trips, oracles.len() * 2 * PARAMGEN.len());
}

/// A key `-paramfile` makes on DHX parameters that carry `j`, a seed, and a
/// counter keeps `j` and drops the seed and counter, as the oracle's does:
/// both write the same public key parameters.
#[test]
fn paramfile_keys_keep_the_files_parameters() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP paramfile_keys_keep_the_files_parameters: no oracle installed");
        return;
    }
    for oracle in &oracles {
        let bench = Bench::new("paramfile");
        fs::copy(
            keys_dir().join("DHX-seed.params.pem"),
            bench.dir.join("params.pem"),
        )
        .unwrap_or_else(|err| panic!("DHX-seed.params.pem: {err}"));
        let mut texts = Vec::new();
        for maker in [oxi_ssl().to_path_buf(), oracle.path.clone()] {
            bench.ok(
                &maker,
                &["genpkey", "-paramfile", "params.pem", "-out", "key.pem"],
            );
            let text = bench.ok(
                &oracle.path,
                &["pkey", "-in", "key.pem", "-pubout", "-text_pub", "-noout"],
            );
            let text = String::from_utf8_lossy(&text.stdout).into_owned();
            // Everything after the public value: the domain parameters.
            let parameters = text.split_once("P:").map(|(_, rest)| rest.to_string());
            texts.push(parameters.unwrap_or_else(|| panic!("no parameters in {text}")));
        }
        assert_eq!(texts[0], texts[1]);
    }
}

/// A `-pkeyopt_passin` prompt takes an answer of 4,095 bytes from stdin,
/// all of them, and refuses one of 4,096, in oxi-ssl and each oracle alike.
#[test]
fn a_prompt_takes_4095_bytes_with_each_oracle() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP a_prompt_takes_4095_bytes_with_each_oracle: no oracle installed");
        return;
    }
    let run = |binary: &Path, answer: usize| {
        let mut child = Command::new(binary)
            .env("OPENSSL_CONF", "/dev/null")
            .args([
                "pkeyutl",
                "-kdf",
                "HKDF",
                "-kdflen",
                "8",
                "-pkeyopt",
                "md:SHA256",
                "-pkeyopt_passin",
                "key",
                "-hexdump",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
        send_input(&mut child, format!("{}\n", "a".repeat(answer)).as_bytes());
        let output = child
            .wait_with_output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
        (output.status.success(), output.stdout)
    };
    for answer in [4095, 4096] {
        let ours = run(oxi_ssl(), answer);
        assert_eq!(ours.0, answer == 4095, "oxi-ssl, {answer} bytes");
        for oracle in &oracles {
            assert_eq!(
                run(&oracle.path, answer),
                ours,
                "{}, {answer} bytes",
                oracle.version
            );
        }
    }
}
