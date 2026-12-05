//! Round trips of the `oxi-ssl` key commands with the `openssl` oracles.
//!
//! Keys, ciphertexts, signatures, and shared secrets made with fresh
//! randomness cannot match the oracle byte for byte, so these tests pass them
//! across instead: what one side makes, the other must read and accept, in
//! both directions, for every ML-KEM, ML-DSA, and SLH-DSA parameter set and
//! for the X25519, X448, Ed25519, Ed448, and EC keys. The recorded corpus in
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
use std::process::{Command, Output};
use std::sync::OnceLock;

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
];

const DERIVERS: &[&str] = &["X25519", "X448", "P-256", "P-384", "P-521"];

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
            .status()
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
/// files every test reads.
struct Bench {
    dir: PathBuf,
}

impl Bench {
    fn new(test: &str, oracle: &Oracle) -> Self {
        let (major, minor, patch) = oracle.release;
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("cli_keys")
            .join(test)
            .join(format!("{major}.{minor}.{patch}"));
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
        Command::new(side.path())
            .current_dir(&self.dir)
            .env("OPENSSL_CONF", "/dev/null")
            .args(args)
            .output()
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
        if algorithm.starts_with("P-") {
            args.extend(["-algorithm", "EC", "-pkeyopt", &group]);
        } else {
            args.extend(["-algorithm", algorithm]);
        }
        self.ok(side, &args);
        self.ok(side, &["pkey", "-in", &key, "-pubout", "-out", &public]);
    }
}

/// Whether `oracle` has keys of `algorithm`, as `openssl list` shows.
fn lists(oracle: &Oracle, algorithm: &str) -> bool {
    let name = if algorithm.starts_with("P-") {
        "EC"
    } else {
        algorithm
    };
    oracle
        .command()
        .args(["list", "-public-key-algorithms", "-select", name])
        .env("OPENSSL_CONF", "/dev/null")
        .output()
        .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("Name:"))
}

/// Runs `check` against every oracle for each of `algorithms` the oracle
/// lists, skipping the others on stderr. `check` returns how many round
/// trips it made, which must add up to what `expected` says for each
/// algorithm run; a 4.1 oracle must list them all.
fn for_each_oracle(
    test: &str,
    algorithms: &[&str],
    expected: impl Fn(&str) -> usize,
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
            planned += expected(algorithm);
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
/// oxi-ssl does not read, so that last step is skipped for it.
#[test]
fn keys_pass_both_ways() {
    let mut algorithms: Vec<&str> = KEMS.to_vec();
    algorithms.extend(SIGNERS);
    algorithms.extend(["X25519", "X448"]);
    for_each_oracle(
        "keys",
        &algorithms,
        |_| 2,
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
                if let Side::Oracle(old) = reader
                    && algorithm.starts_with("P-")
                    && !old.at_least(4, 1)
                {
                    eprintln!(
                        "SKIP: keys: {algorithm}: {} writes EC keys as SEC 1 DER, which \
                         oxi-ssl does not read",
                        old.version
                    );
                    continue;
                }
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
        |_| 2,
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
/// which digest it first.
fn signature_options(algorithm: &str) -> Vec<Vec<&'static str>> {
    let context = ["-pkeyopt", "context-string:oxi-ssl"];
    match algorithm {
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
        ],
        _ => vec![vec![], context.to_vec()],
    }
}

/// A signature one side makes verifies on the other, under each set of
/// options, and the other message fails to verify.
#[test]
fn signatures_verify_both_ways() {
    let expected = |algorithm: &str| 2 * signature_options(algorithm).len();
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
                    let (message, other) = if algorithm.starts_with("P-") && !digested {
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

/// A shared secret derived from one side's key and the other's public key
/// is the one the other side derives from the reverse pair.
#[test]
fn derived_secrets_agree_both_ways() {
    for_each_oracle(
        "derive",
        DERIVERS,
        |_| 2,
        |bench, oracle, algorithm| {
            for (first, second) in both_ways(oracle) {
                bench.keygen(first, algorithm, "a");
                bench.keygen(second, algorithm, "b");
                let derive = |side, key: &str, peer: &str| {
                    bench
                        .ok(
                            side,
                            &["pkeyutl", "-derive", "-inkey", key, "-peerkey", peer],
                        )
                        .stdout
                };
                let ours = derive(first, "a.pem", "b.pub");
                assert!(
                    !ours.is_empty(),
                    "{algorithm}: {} derived nothing",
                    first.name()
                );
                assert_eq!(
                    to_hex(&derive(second, "b.pem", "a.pub")),
                    to_hex(&ours),
                    "{algorithm}: {} and {} derive different secrets",
                    first.name(),
                    second.name()
                );
                assert_eq!(
                    to_hex(&derive(second, "a.pem", "b.pub")),
                    to_hex(&ours),
                    "{algorithm}: {} and {} derive different secrets from one pair",
                    first.name(),
                    second.name()
                );
            }
            2
        },
    );
}

/// `dgst -sign` on one side and `dgst -verify` on the other.
#[test]
fn dgst_signatures_verify_both_ways() {
    let algorithms = ["ML-DSA-65", "SLH-DSA-SHAKE-128f", "ED25519", "ED448"];
    for_each_oracle(
        "dgst",
        &algorithms,
        |_| 2,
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
