//! Round trips of the `oxi-ssl` key commands with the `openssl` oracles.
//!
//! Keys, ciphertexts, signatures, and shared secrets made with fresh
//! randomness cannot match the oracle byte for byte, so these tests pass them
//! across instead: what one side makes, the other must read and accept, in
//! both directions, for every ML-KEM, ML-DSA, and SLH-DSA parameter set and
//! for the X25519, X448, Ed25519, Ed448, EC, RSA, and RSA-PSS keys. So are
//! encrypted keys, under every cipher name oxi-ssl takes and from every
//! passphrase source, and the traditional SEC 1 and PKCS#1 files. The recorded corpus in
//! rust/app-cases/ checks the seeded and deterministic forms byte for byte.
//!
//! Each test counts the round trips it made and asserts the count: every
//! algorithm the oracle lists, in both directions. The 4.1 oracle must list
//! every algorithm; an older one may skip some, saying so on stderr.
//!
//! The binary is built as in cli_dgst.rs: `CARGO_BIN_EXE_oxi-ssl` exists
//! only for tests of the package that owns it.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl_conformance::{ChildDeadline, CommandDeadline};
use oxi_ssl_conformance::{Oracle, to_hex};

const KEMS: &[&str] = &["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

const SIGNERS: &[&str] = &[
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
    "ED25519",
    "ED448",
    "P-256",
    "P-384",
    "P-521",
    "RSA",
    "RSA-PSS",
    RSA_PSS_SHA256,
    RSA_PSS_MD,
    RSA_PSS_MGF1,
];

/// An RSA-PSS key restricted to SHA-256, MGF1 with SHA-256, and salts of at
/// least 32 bytes, which [`Bench::keygen`] makes under this name.
const RSA_PSS_SHA256: &str = "RSA-PSS-SHA256";

/// An RSA-PSS key restricted to SHA-256 alone, so its MGF1 hash is SHA-1
/// and its salts at least 20 bytes, the oracle's defaults.
const RSA_PSS_MD: &str = "RSA-PSS-MD-SHA256";

/// An RSA-PSS key restricted to SHA-256 with MGF1 over SHA-384.
const RSA_PSS_MGF1: &str = "RSA-PSS-MGF1-SHA384";

/// The `genpkey` restrictions of each restricted RSA-PSS key the tests make.
fn restrictions(algorithm: &str) -> Option<&'static [&'static str]> {
    match algorithm {
        RSA_PSS_SHA256 => Some(&[
            "rsa_pss_keygen_md:sha256",
            "rsa_pss_keygen_mgf1_md:sha256",
            "rsa_pss_keygen_saltlen:32",
        ]),
        RSA_PSS_MD => Some(&["rsa_pss_keygen_md:sha256"]),
        RSA_PSS_MGF1 => Some(&["rsa_pss_keygen_md:sha256", "rsa_pss_keygen_mgf1_md:sha384"]),
        _ => None,
    }
}

/// The key types `pkeyutl -derive` takes; a DH or DHX key is named with its
/// group, which [`Bench::keygen`] makes it in.
const DERIVERS: &[&str] = &[
    "X25519",
    "X448",
    "P-256",
    "P-384",
    "P-521",
    "DH-ffdhe2048",
    "DH-modp_1536",
    "DH-dh_2048_224",
    "DHX-ffdhe2048",
    "DHX-dh_1024_160",
];

/// The algorithm and group of a DH or DHX key named as in [`DERIVERS`].
fn dh_group(algorithm: &str) -> Option<(&str, &str)> {
    algorithm
        .split_once('-')
        .filter(|(kind, _)| matches!(*kind, "DH" | "DHX"))
}

/// The message every signature covers, and one it does not.
const MESSAGE: &[u8] = b"The quick brown fox jumps over the lazy dog";
const OTHER_MESSAGE: &[u8] = b"The quick brown fox jumps over the lazy cat";

/// What ECDSA signs: `pkeyutl` takes its input as a digest already made.
const DIGEST: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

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

/// One of the two programs a round trip runs.
#[derive(Clone, Copy)]
enum Side<'a> {
    Oxi,
    Oracle(&'a Oracle),
}

impl Side<'_> {
    fn path(self) -> PathBuf {
        match self {
            Self::Oxi => oxi_ssl().to_path_buf(),
            Self::Oracle(oracle) => oracle.path.clone(),
        }
    }

    fn name(self) -> String {
        match self {
            Self::Oxi => "oxi-ssl".to_string(),
            Self::Oracle(oracle) => oracle.version.clone(),
        }
    }
}

/// The two orders of oxi-ssl and `oracle`: oxi-ssl first, then the oracle.
fn both_ways(oracle: &Oracle) -> [(Side<'_>, Side<'_>); 2] {
    [
        (Side::Oxi, Side::Oracle(oracle)),
        (Side::Oracle(oracle), Side::Oxi),
    ]
}

/// A folder of its own for one test and one oracle, holding the message
/// files every test reads, and removed when the test is done with it. Its
/// name carries the process id and a count, so runs that overlap, such as
/// `scripts/check.sh` and a conformance run in one worktree, never share
/// one and overwrite each other's keys.
struct Bench {
    dir: PathBuf,
}

/// Benches made so far by this process.
static BENCHES: AtomicUsize = AtomicUsize::new(0);

/// The options after which a command names a file it writes.
const OUTPUT_OPTIONS: [&str; 3] = ["-out", "-secret", "-outpubkey"];

impl Bench {
    fn new(test: &str, oracle: &Oracle) -> Self {
        let (major, minor, patch) = oracle.release;
        let count = BENCHES.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("cli_keys")
            .join(test)
            .join(format!(
                "{major}.{minor}.{patch}-{}-{count}",
                std::process::id()
            ));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        }
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        let bench = Self { dir };
        bench.write("msg.txt", MESSAGE);
        bench.write("other.txt", OTHER_MESSAGE);
        bench.write("digest.bin", DIGEST);
        bench
    }

    /// Removes every file `args` tells a command to write, so a command
    /// that fails to write one cannot leave an earlier step's file to be
    /// read as its own.
    fn clear_outputs(&self, args: &[&str]) {
        for pair in args.windows(2) {
            if OUTPUT_OPTIONS.contains(&pair[0]) {
                let path = self.dir.join(pair[1]);
                if path.exists() {
                    fs::remove_file(&path)
                        .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
                }
            }
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.dir.join(name);
        fs::write(&path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    }

    fn read(&self, name: &str) -> Vec<u8> {
        let path = self.dir.join(name);
        fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
    }

    /// Runs `side` in the folder with `args`, with no configuration file.
    fn run(&self, side: Side<'_>, args: &[&str]) -> Output {
        self.clear_outputs(args);
        Command::new(side.path())
            .current_dir(&self.dir)
            .env("OPENSSL_CONF", "/dev/null")
            .args(args)
            .output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", side.name()))
    }

    /// Runs `side` in the folder with `args`, `stdin` on standard input, and
    /// `env` set, with no configuration file.
    fn run_with(
        &self,
        side: Side<'_>,
        args: &[&str],
        stdin: &[u8],
        env: &[(&str, &str)],
    ) -> Output {
        self.clear_outputs(args);
        let mut child = Command::new(side.path())
            .current_dir(&self.dir)
            .env("OPENSSL_CONF", "/dev/null")
            .envs(env.iter().copied())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("{}: {err}", side.name()));
        oxi_ssl_conformance::send_input(&mut child, stdin);
        child
            .wait_with_output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", side.name()))
    }

    /// Runs `side` with `args` and asserts that it succeeded.
    fn ok(&self, side: Side<'_>, args: &[&str]) -> Output {
        let output = self.run(side, args);
        assert!(
            output.status.success(),
            "{}: {args:?} failed: {}",
            side.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// Makes a key of `algorithm` with `side`, as `<prefix>.pem`, and its
    /// public key, as `<prefix>.pub`.
    fn keygen(&self, side: Side<'_>, algorithm: &str, prefix: &str) {
        let key = format!("{prefix}.pem");
        let public = format!("{prefix}.pub");
        let group = format!("group:{algorithm}");
        let mut args = vec!["genpkey", "-out", &key];
        let dh_group_option;
        if algorithm.starts_with("P-") {
            args.extend(["-algorithm", "EC", "-pkeyopt", &group]);
        } else if let Some((kind, name)) = dh_group(algorithm) {
            dh_group_option = format!("group:{name}");
            args.extend(["-algorithm", kind, "-pkeyopt", &dh_group_option]);
        } else if let Some(restrictions) = restrictions(algorithm) {
            args.extend(["-algorithm", "RSA-PSS"]);
            for restriction in restrictions {
                args.extend(["-pkeyopt", restriction]);
            }
        } else {
            args.extend(["-algorithm", algorithm]);
        }
        self.ok(side, &args);
        self.ok(side, &["pkey", "-in", &key, "-pubout", "-out", &public]);
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Whether `oracle` has keys of `algorithm`, as `openssl list` shows.
fn lists(oracle: &Oracle, algorithm: &str) -> bool {
    let name = if algorithm.starts_with("P-") {
        "EC"
    } else if let Some((kind, _)) = dh_group(algorithm) {
        kind
    } else if restrictions(algorithm).is_some() {
        "RSA-PSS"
    } else {
        algorithm
    };
    oracle
        .command()
        .args(["list", "-public-key-algorithms", "-select", name])
        .env("OPENSSL_CONF", "/dev/null")
        .output_in_time()
        .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("Name:"))
}

/// Runs `check` against every oracle for each of `algorithms` the oracle
/// lists, skipping the others on stderr. `check` returns how many round
/// trips it made, which must add up to what `expected` says for each
/// algorithm and oracle run; a 4.1 oracle must list them all.
fn for_each_oracle(
    test: &str,
    algorithms: &[&str],
    expected: impl Fn(&str, &Oracle) -> usize,
    check: impl Fn(&Bench, &Oracle, &str) -> usize,
) {
    let oracles = oxi_ssl_conformance::oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let bench = Bench::new(test, oracle);
        let mut ran = 0;
        let mut round_trips = 0;
        let mut planned = 0;
        for &algorithm in algorithms {
            if !lists(oracle, algorithm) {
                assert!(
                    !oracle.at_least(4, 1),
                    "{test}: {} does not list {algorithm}",
                    oracle.version
                );
                eprintln!("SKIP: {test}: {} does not list {algorithm}", oracle.version);
                continue;
            }
            ran += 1;
            planned += expected(algorithm, oracle);
            round_trips += check(&bench, oracle, algorithm);
        }
        println!(
            "{test}: {}: {round_trips} round trips over {ran} algorithms",
            oracle.version
        );
        assert!(ran > 0, "{test}: {} ran nothing", oracle.version);
        assert_eq!(
            round_trips, planned,
            "{test}: {}: round trips",
            oracle.version
        );
    }
}

/// The public key `side` reads from `key`, as DER.
fn public_der(bench: &Bench, side: Side<'_>, key: &str, inform: &str) -> Vec<u8> {
    bench
        .ok(
            side,
            &[
                "pkey", "-in", key, "-inform", inform, "-pubout", "-outform", "DER",
            ],
        )
        .stdout
}

/// A key one side makes is read by the other, which finds the same public
/// key, calls it valid, and writes it as DER that the first side reads back.
/// OpenSSL 3.5 writes an EC key as SEC 1 DER rather than PKCS #8, which
/// oxi-ssl reads too.
#[test]
fn keys_pass_both_ways() {
    let mut algorithms: Vec<&str> = KEMS.to_vec();
    algorithms.extend(SIGNERS);
    algorithms.extend(["X25519", "X448", "DH-ffdhe2048", "DHX-dh_1024_160"]);
    for_each_oracle(
        "keys",
        &algorithms,
        |_, _| 2,
        |bench, oracle, algorithm| {
            for (maker, reader) in both_ways(oracle) {
                bench.keygen(maker, algorithm, "key");
                let made = public_der(bench, maker, "key.pem", "PEM");
                let read = public_der(bench, reader, "key.pem", "PEM");
                assert_eq!(
                    to_hex(&read),
                    to_hex(&made),
                    "{algorithm}: {} reads another public key from the key {} made",
                    reader.name(),
                    maker.name()
                );
                let check = bench.ok(reader, &["pkey", "-in", "key.pem", "-check", "-noout"]);
                assert_eq!(
                    check.stdout,
                    b"Key is valid\n",
                    "{algorithm}: {}",
                    reader.name()
                );
                bench.ok(
                    reader,
                    &[
                        "pkey", "-in", "key.pem", "-outform", "DER", "-out", "key.der",
                    ],
                );
                let back = public_der(bench, maker, "key.der", "DER");
                assert_eq!(
                    to_hex(&back),
                    to_hex(&made),
                    "{algorithm}: {} reads another public key from the DER {} wrote",
                    maker.name(),
                    reader.name()
                );
            }
            2
        },
    );
}

/// A ciphertext one side encapsulates to the other's key decapsulates to
/// the same 32-byte secret.
#[test]
fn kem_secrets_agree_both_ways() {
    for_each_oracle(
        "kem",
        KEMS,
        |_, _| 2,
        |bench, oracle, algorithm| {
            for (sender, holder) in both_ways(oracle) {
                bench.keygen(holder, algorithm, "key");
                bench.ok(
                    sender,
                    &[
                        "pkeyutl", "-encap", "-pubin", "-inkey", "key.pub", "-out", "ct.bin",
                        "-secret", "sent.bin",
                    ],
                );
                bench.ok(
                    holder,
                    &[
                        "pkeyutl", "-decap", "-inkey", "key.pem", "-in", "ct.bin", "-secret",
                        "got.bin",
                    ],
                );
                let sent = bench.read("sent.bin");
                assert_eq!(sent.len(), 32, "{algorithm}: {} secret", sender.name());
                assert_eq!(
                    to_hex(&bench.read("got.bin")),
                    to_hex(&sent),
                    "{algorithm}: {} decapsulates another secret than {} sent",
                    holder.name(),
                    sender.name()
                );
            }
            2
        },
    );
}

/// The `-pkeyopt` sets a signer is checked under: none, and a context
/// string where the algorithm takes one. ECDSA is checked over a digest
/// made already, and over the message itself with `-rawin` and `-digest`,
/// which digest it first, with a random nonce and with RFC 6979's. RSA is
/// checked under PKCS#1 v1.5 over the raw message and over a digest, under
/// PSS with each salt setting and another MGF1 hash, and under X9.31 over
/// SHA-1 and SHA-2; RSA-PSS with its defaults and a salt length.
fn signature_options(algorithm: &str) -> Vec<Vec<&'static str>> {
    let context = ["-pkeyopt", "context-string:oxi-ssl"];
    let pss = ["-pkeyopt", "rsa_padding_mode:pss"];
    match algorithm {
        "RSA" => vec![
            vec![],
            vec!["-pkeyopt", "digest:sha256"],
            vec!["-rawin"],
            vec!["-digest", "sha384"],
            vec!["-digest", "sha3-256"],
            vec!["-rawin", pss[0], pss[1]],
            vec![
                "-digest",
                "sha512",
                pss[0],
                pss[1],
                "-pkeyopt",
                "rsa_pss_saltlen:max",
                "-pkeyopt",
                "rsa_mgf1_md:sha1",
            ],
            vec![
                "-pkeyopt",
                "digest:sha256",
                pss[0],
                pss[1],
                "-pkeyopt",
                "rsa_pss_saltlen:digest",
            ],
            vec!["-rawin", pss[0], pss[1], "-pkeyopt", "rsa_pss_saltlen:0"],
            vec!["-rawin", "-pkeyopt", "rsa_padding_mode:x931"],
            vec!["-digest", "sha512", "-pkeyopt", "rsa_padding_mode:x931"],
            vec!["-digest", "sha1", "-pkeyopt", "rsa_padding_mode:x931"],
            vec!["-digest", "sha384", "-pkeyopt", "rsa_padding_mode:x931"],
        ],
        "RSA-PSS" => vec![
            vec!["-rawin"],
            vec!["-pkeyopt", "digest:sha256"],
            vec!["-digest", "sha384", "-pkeyopt", "rsa_pss_saltlen:20"],
        ],
        RSA_PSS_SHA256 => vec![
            vec![],
            vec!["-rawin"],
            vec!["-pkeyopt", "rsa_pss_saltlen:max"],
        ],
        RSA_PSS_MD | RSA_PSS_MGF1 => vec![vec![], vec!["-rawin"], vec!["-digest", "SHA2-256"]],
        "ED25519" => vec![
            vec![],
            vec!["-pkeyopt", "instance:Ed25519ctx", context[0], context[1]],
            vec!["-pkeyopt", "instance:Ed25519ph"],
        ],
        "ED448" => vec![
            vec![],
            context.to_vec(),
            vec!["-pkeyopt", "instance:Ed448ph"],
        ],
        _ if algorithm.starts_with("P-") => vec![
            vec![],
            vec!["-rawin"],
            vec!["-digest", "sha256"],
            vec!["-digest", "SHA2-384"],
            vec!["-digest", "sha3-512"],
            vec!["-digest", "sha1"],
            vec!["-rawin", "-pkeyopt", "nonce-type:1"],
            vec!["-pkeyopt", "digest:sha256", "-pkeyopt", "nonce-type:1"],
        ],
        _ => vec![vec![], context.to_vec()],
    }
}

/// A signature one side makes verifies on the other, under each set of
/// options, and the other message fails to verify.
#[test]
fn signatures_verify_both_ways() {
    let expected = |algorithm: &str, _: &Oracle| 2 * signature_options(algorithm).len();
    for_each_oracle(
        "signatures",
        SIGNERS,
        expected,
        |bench, oracle, algorithm| {
            bench.write("other.bin", &[0x55; 32]);
            let options = signature_options(algorithm);
            let mut round_trips = 0;
            for (signer, verifier) in both_ways(oracle) {
                bench.keygen(signer, algorithm, "key");
                for opts in &options {
                    let digested = opts.iter().any(|opt| matches!(*opt, "-rawin" | "-digest"));
                    let takes_digest =
                        algorithm.starts_with("P-") || restrictions(algorithm).is_some();
                    let (message, other) =
                        if (takes_digest && !digested) || opts.contains(&"digest:sha256") {
                            ("digest.bin", "other.bin")
                        } else {
                            ("msg.txt", "other.txt")
                        };
                    let mut sign = vec!["pkeyutl", "-sign", "-inkey", "key.pem", "-in", message];
                    sign.extend(["-out", "sig.bin"]);
                    sign.extend(opts);
                    bench.ok(signer, &sign);
                    let mut verify = vec!["pkeyutl", "-verify", "-pubin", "-inkey", "key.pub"];
                    verify.extend(["-sigfile", "sig.bin", "-in", message]);
                    verify.extend(opts);
                    let verified = bench.run(verifier, &verify);
                    assert_eq!(
                        (verified.status.code(), verified.stdout.as_slice()),
                        (Some(0), &b"Signature Verified Successfully\n"[..]),
                        "{algorithm} {opts:?}: {} does not verify what {} signed: {}",
                        verifier.name(),
                        signer.name(),
                        String::from_utf8_lossy(&verified.stderr)
                    );
                    if let Some(at) = verify.iter().position(|arg| *arg == message) {
                        verify[at] = other;
                    }
                    let refused = bench.run(verifier, &verify);
                    assert_eq!(
                        (refused.status.code(), refused.stdout.as_slice()),
                        (Some(1), &b"Signature Verification Failure\n"[..]),
                        "{algorithm} {opts:?}: {} verifies another message",
                        verifier.name()
                    );
                    round_trips += 1;
                }
            }
            round_trips
        },
    );
}

/// The `-pkeyopt` sets a derivation is checked under: none, and for DH and
/// DHX also `pad:1`, which keeps the secret's leading zero bytes.
fn derive_options(algorithm: &str) -> &'static [&'static [&'static str]] {
    if dh_group(algorithm).is_some() {
        &[&[], &["-pkeyopt", "pad:1"]]
    } else {
        &[&[]]
    }
}

/// A shared secret derived from one side's key and the other's public key
/// is the one the other side derives from the reverse pair, under each set
/// of options.
#[test]
fn derived_secrets_agree_both_ways() {
    for_each_oracle(
        "derive",
        DERIVERS,
        |algorithm, _| 2 * derive_options(algorithm).len(),
        |bench, oracle, algorithm| {
            let mut round_trips = 0;
            for (first, second) in both_ways(oracle) {
                bench.keygen(first, algorithm, "a");
                bench.keygen(second, algorithm, "b");
                for options in derive_options(algorithm) {
                    let derive = |side, key: &str, peer: &str| {
                        let mut args = vec!["pkeyutl", "-derive", "-inkey", key, "-peerkey", peer];
                        args.extend_from_slice(options);
                        bench.ok(side, &args).stdout
                    };
                    let ours = derive(first, "a.pem", "b.pub");
                    assert!(
                        !ours.is_empty(),
                        "{algorithm} {options:?}: {} derived nothing",
                        first.name()
                    );
                    assert_eq!(
                        to_hex(&derive(second, "b.pem", "a.pub")),
                        to_hex(&ours),
                        "{algorithm} {options:?}: {} and {} derive different secrets",
                        first.name(),
                        second.name()
                    );
                    assert_eq!(
                        to_hex(&derive(second, "a.pem", "b.pub")),
                        to_hex(&ours),
                        "{algorithm} {options:?}: {} and {} derive different secrets from one pair",
                        first.name(),
                        second.name()
                    );
                    round_trips += 1;
                }
            }
            round_trips
        },
    );
}

/// A DH or DHX key one side makes with `priv_len:300` has a private value
/// of at most 300 bits, and both sides dump it alike: a DH key's file
/// records the length, which the dump shows, and a DHX key's does not.
#[test]
fn dh_private_lengths_pass_both_ways() {
    for_each_oracle(
        "dh-priv-len",
        &["DH-ffdhe2048", "DHX-ffdhe2048"],
        |_, _| 2,
        |bench, oracle, algorithm| {
            let Some((kind, group)) = dh_group(algorithm) else {
                return 0;
            };
            let group = format!("group:{group}");
            for (maker, reader) in both_ways(oracle) {
                bench.ok(
                    maker,
                    &[
                        "genpkey",
                        "-algorithm",
                        kind,
                        "-pkeyopt",
                        &group,
                        "-pkeyopt",
                        "priv_len:300",
                        "-out",
                        "key.pem",
                    ],
                );
                let dump = |side| {
                    String::from_utf8_lossy(
                        &bench
                            .ok(side, &["pkey", "-in", "key.pem", "-text", "-noout"])
                            .stdout,
                    )
                    .into_owned()
                };
                // OpenSSL 3.5 prints 15 bytes a line and a 00 before a
                // number whose top bit is set, so against it only the lines
                // that are not bytes are compared.
                let lines = |text: &str| -> Vec<String> {
                    text.lines()
                        .filter(|line| oracle.at_least(4, 1) || !line.starts_with("    "))
                        .map(str::to_string)
                        .collect()
                };
                let text = dump(maker);
                assert_eq!(
                    lines(&dump(reader)),
                    lines(&text),
                    "{algorithm}: {}",
                    reader.name()
                );
                let private: usize = text
                    .split("public-key:")
                    .next()
                    .unwrap_or_default()
                    .lines()
                    .skip(2)
                    .map(|line| line.trim().trim_end_matches(':').split(':').count())
                    .sum();
                assert!(
                    (1..=38).contains(&private),
                    "{algorithm}: {} made a {private}-byte private value",
                    maker.name()
                );
                assert_eq!(
                    text.contains("recommended-private-length: 300 bits"),
                    kind == "DH",
                    "{algorithm}: {}",
                    maker.name()
                );
            }
            2
        },
    );
}

/// `dgst -sign` on one side and `dgst -verify` on the other. ECDSA's
/// nonce is random here, so these signatures cannot be recorded.
#[test]
fn dgst_signatures_verify_both_ways() {
    let algorithms = [
        "ML-DSA-65",
        "SLH-DSA-SHAKE-128f",
        "ED25519",
        "ED448",
        "P-256",
        "P-384",
        "P-521",
        "RSA",
        "RSA-PSS",
        RSA_PSS_SHA256,
        RSA_PSS_MD,
        RSA_PSS_MGF1,
    ];
    for_each_oracle(
        "dgst",
        &algorithms,
        |_, _| 2,
        |bench, oracle, algorithm| {
            for (signer, verifier) in both_ways(oracle) {
                bench.keygen(signer, algorithm, "key");
                bench.ok(
                    signer,
                    &["dgst", "-sign", "key.pem", "-out", "sig.bin", "msg.txt"],
                );
                let verified = bench.run(
                    verifier,
                    &[
                        "dgst",
                        "-verify",
                        "key.pub",
                        "-signature",
                        "sig.bin",
                        "msg.txt",
                    ],
                );
                assert_eq!(
                    (verified.status.code(), verified.stdout.as_slice()),
                    (Some(0), &b"Verified OK\n"[..]),
                    "{algorithm}: {} does not verify what {} signed: {}",
                    verifier.name(),
                    signer.name(),
                    String::from_utf8_lossy(&verified.stderr)
                );
            }
            2
        },
    );
}

/// Every cipher name oxi-ssl takes for a key file, with the name the
/// oracle's `asn1parse` gives the cipher it writes.
const CIPHERS: &[(&str, &str)] = &[
    ("aes-128-cbc", "aes-128-cbc"),
    ("aes-192-cbc", "aes-192-cbc"),
    ("aes-256-cbc", "aes-256-cbc"),
    ("aes128", "aes-128-cbc"),
    ("aes192", "aes-192-cbc"),
    ("aes256", "aes-256-cbc"),
    ("AES-256-CBC", "aes-256-cbc"),
    ("2.16.840.1.101.3.4.1.2", "aes-128-cbc"),
    ("aes-128-ecb", "aes-128-ecb"),
    ("AES-256-ECB", "aes-256-ecb"),
    ("2.16.840.1.101.3.4.1.21", "aes-192-ecb"),
    ("camellia-256-ecb", "camellia-256-ecb"),
    ("aria-128-ecb", "aria-128-ecb"),
];

/// A passphrase source, as the argument names it, with what the command
/// gets on stdin and in its environment.
struct Source {
    arg: &'static str,
    stdin: &'static [u8],
    env: &'static [(&'static str, &'static str)],
}

/// Every form of passphrase source, each giving `secret`. The bench holds
/// `pass.txt`.
const SOURCES: &[Source] = &[
    Source {
        arg: "pass:secret",
        stdin: b"",
        env: &[],
    },
    Source {
        arg: "env:OXI_SSL_PASS",
        stdin: b"",
        env: &[("OXI_SSL_PASS", "secret")],
    },
    Source {
        arg: "file:pass.txt",
        stdin: b"",
        env: &[],
    },
    Source {
        arg: "fd:0",
        stdin: b"secret\n",
        env: &[],
    },
    Source {
        arg: "stdin",
        stdin: b"secret\n",
        env: &[],
    },
];

impl Bench {
    /// Runs `side` with `args` and `source`'s stdin and environment, and
    /// asserts that it succeeded.
    fn ok_with(&self, side: Side<'_>, args: &[&str], source: &Source) -> Output {
        let output = self.run_with(side, args, source.stdin, source.env);
        assert!(
            output.status.success(),
            "{}: {args:?} failed: {}",
            side.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// The cipher the oracle's `asn1parse` names in the encrypted key file
    /// `name`.
    fn cipher_of(&self, oracle: &Oracle, name: &str) -> String {
        let output = oracle
            .command()
            .current_dir(&self.dir)
            .env("OPENSSL_CONF", "/dev/null")
            .args(["asn1parse", "-in", name, "-inform", "PEM"])
            .output_in_time()
            .unwrap_or_else(|err| panic!("asn1parse: {err}"));
        let text = String::from_utf8_lossy(&output.stdout);
        CIPHERS
            .iter()
            .map(|(_, written)| *written)
            .find(|written| text.contains(&format!(":{written}")))
            .unwrap_or("none")
            .to_string()
    }
}

/// A key one side encrypts, under each cipher name and with the passphrase
/// from each source, the other side decrypts with the passphrase from the
/// same source, finding the same public key; the file names the cipher.
#[test]
fn encrypted_keys_pass_both_ways() {
    for_each_oracle(
        "encrypted",
        &["ED25519"],
        |_, _| 2 * CIPHERS.len() * SOURCES.len(),
        |bench, oracle, algorithm| {
            bench.write("pass.txt", b"secret\n");
            let mut round_trips = 0;
            for (maker, reader) in both_ways(oracle) {
                for (cipher, written) in CIPHERS {
                    let option = format!("-{cipher}");
                    for source in SOURCES {
                        let args = [
                            "genpkey",
                            "-algorithm",
                            algorithm,
                            &option,
                            "-pass",
                            source.arg,
                            "-out",
                            "enc.pem",
                        ];
                        bench.ok_with(maker, &args, source);
                        assert_eq!(
                            bench.cipher_of(oracle, "enc.pem"),
                            *written,
                            "{} wrote {cipher}",
                            maker.name()
                        );
                        let public = |side| {
                            let args = [
                                "pkey", "-in", "enc.pem", "-passin", source.arg, "-pubout",
                                "-outform", "DER",
                            ];
                            bench.ok_with(side, &args, source).stdout
                        };
                        assert_eq!(
                            to_hex(&public(reader)),
                            to_hex(&public(maker)),
                            "{cipher} from {}: {} reads another key than {} wrote",
                            source.arg,
                            reader.name(),
                            maker.name()
                        );
                        round_trips += 1;
                    }
                }
            }
            round_trips
        },
    );
}

/// A key of each kind one side encrypts with `pkey`, as PEM and as DER,
/// the other side decrypts and re-encrypts for the first. OpenSSL 3.5
/// encrypts PEM only (`Cipher options are supported only for PEM output`),
/// so with it DER is left out.
#[test]
fn encrypted_key_types_pass_both_ways() {
    let algorithms = [
        "ML-KEM-768",
        "ML-DSA-65",
        "SLH-DSA-SHA2-128f",
        "X25519",
        "ED448",
        "P-384",
        "RSA",
        "RSA-PSS",
        "DHX-ffdhe2048",
    ];
    let outforms = |oracle: &Oracle| {
        if oracle.at_least(4, 0) {
            &["PEM", "DER"][..]
        } else {
            &["PEM"][..]
        }
    };
    for_each_oracle(
        "encrypted-types",
        &algorithms,
        |_, oracle| 2 * outforms(oracle).len(),
        |bench, oracle, algorithm| {
            let mut round_trips = 0;
            for (maker, reader) in both_ways(oracle) {
                bench.keygen(maker, algorithm, "key");
                for &outform in outforms(oracle) {
                    bench.ok(
                        maker,
                        &[
                            "pkey",
                            "-in",
                            "key.pem",
                            "-aes-192-cbc",
                            "-passout",
                            "pass:secret",
                            "-outform",
                            outform,
                            "-out",
                            "enc.key",
                        ],
                    );
                    let read = public_of(
                        bench,
                        reader,
                        &[
                            "-in",
                            "enc.key",
                            "-inform",
                            outform,
                            "-passin",
                            "pass:secret",
                        ],
                    );
                    assert_eq!(
                        to_hex(&read),
                        to_hex(&public_der(bench, maker, "key.pem", "PEM")),
                        "{algorithm} {outform}: {} reads another key than {} encrypted",
                        reader.name(),
                        maker.name()
                    );
                    bench.ok(
                        reader,
                        &[
                            "pkey",
                            "-in",
                            "enc.key",
                            "-passin",
                            "pass:secret",
                            "-aes128",
                            "-passout",
                            "pass:other",
                            "-out",
                            "again.pem",
                        ],
                    );
                    let back =
                        public_of(bench, maker, &["-in", "again.pem", "-passin", "pass:other"]);
                    assert_eq!(to_hex(&back), to_hex(&read), "{algorithm} {outform}");
                    round_trips += 1;
                }
            }
            round_trips
        },
    );
}

/// The public key, as DER, that `side` reads with the `pkey` arguments
/// `args`.
fn public_of(bench: &Bench, side: Side<'_>, args: &[&str]) -> Vec<u8> {
    let mut all = vec!["pkey"];
    all.extend(args);
    all.extend(["-pubout", "-outform", "DER"]);
    bench.ok(side, &all).stdout
}

/// A key one side encrypts under `secret` is refused under `wrong` by the
/// other side, by `pkey`, `pkeyutl`, and `dgst`, each with the 4.1 oracle's
/// message and exit status.
#[test]
fn a_wrong_passphrase_is_refused_both_ways() {
    for_each_oracle(
        "wrong-passphrase",
        &["ED25519", "RSA"],
        |_, _| 2,
        |bench, oracle, algorithm| {
            for (maker, reader) in both_ways(oracle) {
                bench.keygen(maker, algorithm, "key");
                bench.ok(
                    maker,
                    &[
                        "pkey",
                        "-in",
                        "key.pem",
                        "-aes256",
                        "-passout",
                        "pass:secret",
                        "-out",
                        "enc.pem",
                    ],
                );
                let refusals = [
                    (
                        vec!["pkey", "-in", "enc.pem", "-passin", "pass:wrong"],
                        "Could not find or decode private key of key from enc.pem\n",
                    ),
                    (
                        vec![
                            "pkeyutl",
                            "-sign",
                            "-rawin",
                            "-inkey",
                            "enc.pem",
                            "-passin",
                            "pass:wrong",
                            "-in",
                            "msg.txt",
                        ],
                        "Could not find or decode private key from enc.pem\n",
                    ),
                    (
                        vec![
                            "dgst",
                            "-sign",
                            "enc.pem",
                            "-passin",
                            "pass:wrong",
                            "msg.txt",
                        ],
                        "Could not find or decode private key from enc.pem\n",
                    ),
                ];
                for (args, line) in refusals {
                    let refused = bench.run(reader, &args);
                    let stderr = String::from_utf8_lossy(&refused.stderr);
                    assert_eq!(
                        (refused.status.code(), refused.stdout.is_empty()),
                        (Some(1), true),
                        "{algorithm} {args:?}: {} takes a wrong passphrase",
                        reader.name()
                    );
                    // OpenSSL 3.5 words the line `Could not find private key`.
                    let worded = matches!(reader, Side::Oracle(oracle) if !oracle.at_least(4, 1));
                    assert!(
                        worded || stderr.starts_with(line),
                        "{algorithm} {args:?}: {}: {stderr}",
                        reader.name()
                    );
                }
                let right = public_of(bench, reader, &["-in", "enc.pem", "-passin", "pass:secret"]);
                assert!(!right.is_empty(), "{}", reader.name());
            }
            2
        },
    );
}

/// The traditional files one side writes with `pkey -traditional`, SEC 1
/// for EC and PKCS#1 for RSA, in PEM and DER, the other side reads, and an
/// RSA public key as PKCS#1 too, which only the oracle writes.
#[test]
fn traditional_files_pass_both_ways() {
    for_each_oracle(
        "traditional",
        &["P-256", "P-384", "P-521", "RSA"],
        |_, _| 4,
        |bench, oracle, algorithm| {
            let label = if algorithm == "RSA" {
                "-----BEGIN RSA PRIVATE KEY-----\n"
            } else {
                "-----BEGIN EC PRIVATE KEY-----\n"
            };
            let mut round_trips = 0;
            for (maker, reader) in both_ways(oracle) {
                bench.keygen(maker, algorithm, "key");
                let made = public_der(bench, maker, "key.pem", "PEM");
                for (outform, file) in [("PEM", "trad.pem"), ("DER", "trad.der")] {
                    bench.ok(
                        maker,
                        &[
                            "pkey",
                            "-in",
                            "key.pem",
                            "-traditional",
                            "-outform",
                            outform,
                            "-out",
                            file,
                        ],
                    );
                    if outform == "PEM" {
                        let text = bench.read(file);
                        assert!(
                            text.starts_with(label.as_bytes()),
                            "{algorithm}: {} wrote {}",
                            maker.name(),
                            String::from_utf8_lossy(&text)
                        );
                    }
                    assert_eq!(
                        to_hex(&public_der(bench, reader, file, outform)),
                        to_hex(&made),
                        "{algorithm} {outform}: {} reads another key than {} wrote",
                        reader.name(),
                        maker.name()
                    );
                    round_trips += 1;
                }
            }
            if algorithm == "RSA" {
                bench.clear_outputs(&["-out", "pkcs1.pem"]);
                let pkcs1 = oracle
                    .command()
                    .current_dir(&bench.dir)
                    .env("OPENSSL_CONF", "/dev/null")
                    .args([
                        "rsa",
                        "-in",
                        "key.pem",
                        "-RSAPublicKey_out",
                        "-out",
                        "pkcs1.pem",
                    ])
                    .output_in_time()
                    .is_ok_and(|output| output.status.success());
                assert!(pkcs1, "{}: rsa -RSAPublicKey_out", oracle.version);
                let read = bench.ok(
                    Side::Oxi,
                    &["pkey", "-pubin", "-in", "pkcs1.pem", "-outform", "DER"],
                );
                assert_eq!(
                    to_hex(&read.stdout),
                    to_hex(&public_der(bench, Side::Oracle(oracle), "key.pem", "PEM")),
                    "oxi-ssl reads another key from an RSA PUBLIC KEY"
                );
            }
            round_trips
        },
    );
}

/// An RSA-PSS key restricted to SHA-256 refuses any other digest for the
/// input the command hashes, on either side: `pkeyutl -digest` as it sets
/// up the signature, before it reads anything, and `dgst` with another
/// digest named.
#[test]
fn a_restricted_key_refuses_another_digest_both_ways() {
    for_each_oracle(
        "restricted-digest",
        &[RSA_PSS_MD],
        |_, _| 2,
        |bench, oracle, algorithm| {
            for (maker, refuser) in both_ways(oracle) {
                bench.keygen(maker, algorithm, "key");
                let refusals = [
                    (
                        vec![
                            "pkeyutl", "-sign", "-rawin", "-digest", "sha384", "-inkey", "key.pem",
                            "-in", "msg.txt",
                        ],
                        "pkeyutl: Error initializing context\n",
                    ),
                    (
                        vec![
                            "pkeyutl", "-verify", "-digest", "sha1", "-pubin", "-inkey", "key.pub",
                            "-in", "msg.txt",
                        ],
                        "pkeyutl: Error initializing context\n",
                    ),
                    (
                        vec!["dgst", "-sha384", "-sign", "key.pem", "msg.txt"],
                        "Error setting context\n",
                    ),
                ];
                for (args, line) in refusals {
                    let refused = bench.run(refuser, &args);
                    let stderr = String::from_utf8_lossy(&refused.stderr);
                    assert_eq!(
                        (refused.status.code(), refused.stdout.is_empty()),
                        (Some(1), true),
                        "{args:?}: {} takes a digest the key {} made refuses: {stderr}",
                        refuser.name(),
                        maker.name()
                    );
                    assert!(
                        stderr.starts_with(line),
                        "{args:?}: {}: {stderr}",
                        refuser.name()
                    );
                }
            }
            2
        },
    );
}

/// The PSS salt lengths each side takes by default agree: a signature made
/// with the default salt verifies with a salt as long as the digest, and
/// one made with no salt verifies with the default.
#[test]
fn pss_default_salts_agree_both_ways() {
    let pss = [
        "-pkeyopt",
        "digest:sha256",
        "-pkeyopt",
        "rsa_padding_mode:pss",
    ];
    let pairs: [(&[&str], &[&str]); 2] = [
        (&[], &["-pkeyopt", "rsa_pss_saltlen:digest"]),
        (&["-pkeyopt", "rsa_pss_saltlen:0"], &[]),
    ];
    for_each_oracle(
        "pss-defaults",
        &["RSA"],
        |_, _| 2 * pairs.len(),
        |bench, oracle, algorithm| {
            let mut round_trips = 0;
            for (signer, verifier) in both_ways(oracle) {
                bench.keygen(signer, algorithm, "key");
                for (signed, verified) in pairs {
                    let mut sign = vec!["pkeyutl", "-sign", "-inkey", "key.pem", "-in"];
                    sign.extend(["digest.bin", "-out", "sig.bin"]);
                    sign.extend(pss);
                    sign.extend(signed);
                    bench.ok(signer, &sign);
                    let mut verify = vec!["pkeyutl", "-verify", "-pubin", "-inkey", "key.pub"];
                    verify.extend(["-in", "digest.bin", "-sigfile", "sig.bin"]);
                    verify.extend(pss);
                    verify.extend(verified);
                    let output = bench.run(verifier, &verify);
                    assert_eq!(
                        (output.status.code(), output.stdout.as_slice()),
                        (Some(0), &b"Signature Verified Successfully\n"[..]),
                        "{signed:?} then {verified:?}: {} does not verify what {} signed: {}",
                        verifier.name(),
                        signer.name(),
                        String::from_utf8_lossy(&output.stderr)
                    );
                    round_trips += 1;
                }
            }
            round_trips
        },
    );
}

/// `fd:N` reads descriptor N from where it stands, as the oracle does:
/// after a line the shell read from it first, and, when `-passout` names
/// it in another spelling, after all that `-passin` read ahead, which is
/// the whole of a short file. The same spelling reads the next line, and
/// a descriptor open for writing only is not read. Unix only, where the shell can hand the command a descriptor.
#[cfg(unix)]
#[test]
fn descriptors_are_read_from_where_they_stand() {
    let runs: [(&str, &str, &[&str]); 4] = [
        (
            "first\nsecret\n",
            "read -r skip <&3;",
            &["-passin", "fd:3", "-noout"],
        ),
        (
            "secret\nnext\n",
            "",
            &[
                "-passin", "fd:3", "-passout", "fd:03", "-aes128", "-out", "out.pem",
            ],
        ),
        (
            "secret\nnext\n",
            "",
            &[
                "-passin", "fd:3", "-passout", "fd:3", "-aes128", "-out", "out.pem",
            ],
        ),
        (
            "secret\n",
            "exec 3>>lines.txt;",
            &["-passin", "fd:3", "-noout"],
        ),
    ];
    for_each_oracle(
        "descriptors",
        &["ED25519"],
        |_, _| runs.len(),
        |bench, oracle, algorithm| {
            bench.keygen(Side::Oracle(oracle), algorithm, "key");
            bench.ok(
                Side::Oracle(oracle),
                &[
                    "pkey",
                    "-in",
                    "key.pem",
                    "-aes128",
                    "-passout",
                    "pass:secret",
                    "-out",
                    "enc.pem",
                ],
            );
            for (lines, first, args) in runs {
                bench.write("lines.txt", lines.as_bytes());
                let run = |side: Side<'_>| {
                    let output = Command::new("sh")
                        .current_dir(&bench.dir)
                        .env("OPENSSL_CONF", "/dev/null")
                        .arg("-c")
                        .arg(format!("exec 3<lines.txt; {first} exec \"$0\" \"$@\""))
                        .arg(side.path())
                        .args(["pkey", "-in", "enc.pem"])
                        .args(args)
                        .stdin(Stdio::null())
                        .output_in_time()
                        .unwrap_or_else(|err| panic!("sh: {err}"));
                    let stderr: String = String::from_utf8_lossy(&output.stderr)
                        .lines()
                        .filter(|line| !line.contains(":error:"))
                        .map(|line| format!("{line}\n"))
                        .collect();
                    (output.status.code(), stderr)
                };
                assert_eq!(
                    run(Side::Oxi),
                    run(Side::Oracle(oracle)),
                    "{first} {args:?} over {lines:?}: oxi-ssl and {}",
                    oracle.version
                );
            }
            runs.len()
        },
    );
}
