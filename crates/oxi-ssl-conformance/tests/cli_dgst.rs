//! Differential tests of the `oxi-ssl dgst` command against the `openssl`
//! oracles.
//!
//! Both binaries digest the same 1,001 pseudo-random files, one of each
//! length from 0 to 1,000 bytes, in one run per digest and option set, and
//! their stdout and exit codes must match byte for byte. The runs cover every
//! digest each oracle lists, SHAKE at several output lengths, HMAC through
//! `-hmac` and `-mac HMAC`, the output formats, the default digest, and the
//! digest commands such as `oxi-ssl sha2-256`. The six digests OpenSSL 4.0
//! added to `dgst` but not to the hash functions other commands take
//! (cSHAKE, CSHAKE-KECCAK, NULL and ML-DSA-MU) are compared with 4.1
//! oracles, failures included.
//!
//! `CARGO_BIN_EXE_oxi-ssl` exists only for tests of the package that owns
//! the binary, so this test builds `oxi-ssl` with the cargo that built the
//! test, in the profile the test runs in, and runs it from the same target
//! folder.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

use oxi_ssl::hash::{Algorithm, MessageDigest};
use oxi_ssl_conformance::{ChildDeadline, CommandDeadline};
use oxi_ssl_conformance::{Oracle, to_hex};

/// Every file length from 0 to this one is digested.
const LONGEST: usize = 1000;
/// SHAKE output lengths: shorter than a lane, the two security strengths
/// doubled, one past each rate, and several squeezes long.
const XOF_LENGTHS: [usize; 6] = [1, 32, 64, 137, 169, 500];
/// `-xoflen` values both oracles refuse: zero, written two ways, a negative
/// number, a word, and one past the largest `int`.
const REFUSED_XOF_LENGTHS: [&str; 5] = ["0", "00", "-1", "abc", "2147483648"];
/// Seeds keys apart from file bodies of the same length.
const KEY_SEED: u64 = 1 << 32;

/// Deterministic bytes from SplitMix64 seeded with `seed`.
fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        bytes.extend((z ^ (z >> 31)).to_le_bytes());
    }
    bytes.truncate(len);
    bytes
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

/// The test files, in a folder of their own, named by their length.
struct Files {
    dir: PathBuf,
    names: Vec<String>,
    longest: Vec<u8>,
}

/// Writes `bytes` to `path` through a file of this process's own and a
/// rename, so a run that overlaps this one, and writes the same files into
/// the same folder, never reads one half written.
fn write_atomically(path: &Path, bytes: &[u8]) {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    fs::write(&temporary, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    fs::rename(&temporary, path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

fn files() -> &'static Files {
    static FILES: OnceLock<Files> = OnceLock::new();
    FILES.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli_dgst");
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        let mut names = Vec::new();
        let mut longest = Vec::new();
        for len in 0..=LONGEST {
            let name = len.to_string();
            let body = pseudo_random_bytes(len as u64, len);
            write_atomically(&dir.join(&name), &body);
            names.push(name);
            longest = body;
        }
        Files {
            dir,
            names,
            longest,
        }
    })
}

/// Runs `binary` in the files folder with `args`, then `stdin` on its
/// standard input.
fn run(binary: &Path, args: &[String], stdin: &[u8]) -> Output {
    let mut child = Command::new(binary)
        .current_dir(&files().dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    oxi_ssl_conformance::send_input(&mut child, stdin);
    child
        .wait_with_output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()))
}

/// Runs `args` through the oracle and through oxi-ssl, over every file, or
/// over stdin with `stdin`, and asserts that the exit codes and stdout
/// match. Returns how many inputs it compared.
fn compare(oracle: &Oracle, args: &[String], stdin: Option<&[u8]>) -> usize {
    let mut full = args.to_vec();
    if stdin.is_none() {
        full.extend(files().names.iter().cloned());
    }
    let input = stdin.unwrap_or_default();
    let theirs = run(&oracle.path, &full, input);
    let ours = run(oxi_ssl(), &full, input);
    assert_eq!(
        (ours.status.code(), theirs.status.success()),
        (theirs.status.code(), true),
        "{}: {args:?}: exit codes; oracle stderr: {}",
        oracle.version,
        String::from_utf8_lossy(&theirs.stderr)
    );
    if ours.stdout != theirs.stdout {
        let line = ours
            .stdout
            .split(|&b| b == b'\n')
            .zip(theirs.stdout.split(|&b| b == b'\n'))
            .position(|(a, b)| a != b);
        panic!(
            "{}: {args:?}: stdout differs at line {line:?}: ours {} bytes, theirs {} bytes\nours:   {}\ntheirs: {}",
            oracle.version,
            ours.stdout.len(),
            theirs.stdout.len(),
            to_hex(ours.stdout.get(..64).unwrap_or(&ours.stdout)),
            to_hex(theirs.stdout.get(..64).unwrap_or(&theirs.stdout)),
        );
    }
    if stdin.is_some() {
        1
    } else {
        files().names.len()
    }
}

/// The algorithms `openssl list -digest-algorithms` names in its
/// `Provided:` section.
fn listed(oracle: &Oracle) -> Vec<Algorithm> {
    let output = oracle
        .command()
        .args(["list", "-digest-algorithms"])
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    let text = String::from_utf8_lossy(&output.stdout);
    let provided = text.find("Provided:").map_or(&*text, |at| &text[at..]);
    let mut algorithms = Vec::new();
    for token in provided.split(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | ',')) {
        if let Some(algorithm) = Algorithm::from_name(token)
            && !algorithms.contains(&algorithm)
        {
            algorithms.push(algorithm);
        }
    }
    algorithms
}

/// Runs `check` against every oracle for each algorithm `wanted` picks that
/// the oracle lists, skipping the others on stderr. Each oracle must make
/// at least one comparison.
fn for_each_listed(
    test: &str,
    wanted: impl Fn(Algorithm) -> bool,
    check: impl Fn(&Oracle, Algorithm) -> usize,
) {
    let oracles = oxi_ssl_conformance::oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let listed = listed(oracle);
        let mut compared = 0;
        for &algorithm in Algorithm::ALL.iter().filter(|&&a| wanted(a)) {
            if listed.contains(&algorithm) {
                compared += check(oracle, algorithm);
            } else {
                eprintln!(
                    "SKIP: {test}: {} does not list {}",
                    oracle.version,
                    algorithm.name()
                );
            }
        }
        println!("{test}: {}: {compared} comparisons", oracle.version);
        assert!(compared > 0, "{test}: {} compared nothing", oracle.version);
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|arg| (*arg).to_string()).collect()
}

/// The option that names `algorithm`, such as `-sha2-256`.
fn option(algorithm: Algorithm) -> String {
    format!("-{}", algorithm.name().to_ascii_lowercase())
}

/// A key of printable ASCII, which fits on a command line.
fn printable_key(len: usize) -> String {
    pseudo_random_bytes(KEY_SEED + len as u64, len)
        .into_iter()
        .map(|byte| char::from(b'!' + byte % 94))
        .collect()
}

#[test]
fn every_digest_matches_on_files_and_stdin() {
    for_each_listed(
        "dgst",
        |algorithm| !algorithm.is_xof(),
        |oracle, algorithm| {
            let digest = ["dgst".to_string(), option(algorithm)];
            compare(oracle, &digest, None) + compare(oracle, &digest, Some(&files().longest))
        },
    );
}

#[test]
fn shake_matches_at_several_output_lengths() {
    for_each_listed("dgst shake", Algorithm::is_xof, |oracle, algorithm| {
        XOF_LENGTHS
            .into_iter()
            .map(|len| {
                let shake = [
                    "dgst".to_string(),
                    option(algorithm),
                    "-xoflen".to_string(),
                    len.to_string(),
                ];
                compare(oracle, &shake, None)
            })
            .sum()
    });
}

/// Each refused `-xoflen` fails the same way in both: the exit code, no
/// output, and the first two lines of stderr, the reason and the pointer to
/// `-help`. OpenSSL 4.1 adds a third line, its failed fetch of the digest.
#[test]
fn refused_shake_lengths_fail_alike() {
    fn failure(output: &Output) -> (Option<i32>, &[u8], Vec<String>) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr.lines().take(2).map(str::to_string).collect();
        (output.status.code(), &output.stdout, reason)
    }
    for_each_listed(
        "dgst refused xoflen",
        Algorithm::is_xof,
        |oracle, algorithm| {
            for len in REFUSED_XOF_LENGTHS {
                let args = args(&["dgst", &option(algorithm), "-xoflen", len]);
                // No input: each exits before reading any, so a write could
                // find the pipe closed.
                let theirs = run(&oracle.path, &args, b"");
                let ours = run(oxi_ssl(), &args, b"");
                assert!(
                    !theirs.status.success(),
                    "{}: {args:?}: the oracle took it",
                    oracle.version
                );
                assert_eq!(
                    failure(&ours),
                    failure(&theirs),
                    "{}: {args:?}",
                    oracle.version
                );
            }
            REFUSED_XOF_LENGTHS.len()
        },
    );
}

/// Keys shorter than, as long as, and longer than the block, through
/// `-hmac` and through `-mac HMAC -macopt hexkey:`.
#[test]
fn hmac_matches_for_keys_around_the_block() {
    for_each_listed(
        "dgst hmac",
        |algorithm| !algorithm.is_xof(),
        |oracle, algorithm| {
            let block = algorithm.block_len();
            [1, block - 1, block, block + 1, 2 * block + 5]
                .into_iter()
                .map(|key_len| {
                    let key = printable_key(key_len);
                    let hmac = [
                        "dgst".to_string(),
                        option(algorithm),
                        "-hmac".to_string(),
                        key,
                    ];
                    let hexkey = format!(
                        "hexkey:{}",
                        to_hex(&pseudo_random_bytes(KEY_SEED + key_len as u64, key_len))
                    );
                    let mac = [
                        "dgst".to_string(),
                        option(algorithm),
                        "-mac".to_string(),
                        "HMAC".to_string(),
                        "-macopt".to_string(),
                        hexkey,
                    ];
                    compare(oracle, &hmac, None) + compare(oracle, &mac, None)
                })
                .sum()
        },
    );
}

#[test]
fn output_formats_match() {
    for_each_listed(
        "dgst formats",
        |algorithm| matches!(algorithm, Algorithm::Sha256 | Algorithm::Shake128),
        |oracle, algorithm| {
            let mut base = vec!["dgst".to_string(), option(algorithm)];
            if algorithm.is_xof() {
                base.extend(args(&["-xoflen", "20"]));
            } else {
                base.extend(args(&["-hmac", "key"]));
            }
            [&["-c"][..], &["-r"], &["-binary"], &["-c", "-r", "-hex"]]
                .into_iter()
                .map(|format| {
                    let mut run = base.clone();
                    run.extend(args(format));
                    compare(oracle, &run, None) + compare(oracle, &run, Some(b"abc"))
                })
                .sum()
        },
    );
}

#[test]
fn default_digest_and_digest_commands_match() {
    for_each_listed(
        "digest commands",
        |algorithm| !algorithm.is_xof(),
        |oracle, algorithm| {
            // OpenSSL 3.5 runs a digest as a command only when its legacy
            // name table holds the name, and these digests it provides are
            // not there ("Invalid command"); 4.1 runs every digest it
            // provides.
            let not_a_command_on_3_5 = matches!(
                algorithm,
                Algorithm::Sha256_192
                    | Algorithm::Keccak224
                    | Algorithm::Keccak256
                    | Algorithm::Keccak384
                    | Algorithm::Keccak512
            );
            if not_a_command_on_3_5 && !oracle.at_least(4, 1) {
                eprintln!(
                    "SKIP: digest commands: {} has no command {}",
                    oracle.version,
                    algorithm.name()
                );
                return 0;
            }
            let command = [algorithm.name().to_ascii_lowercase()];
            let default = args(&["dgst"]);
            let fingerprint = args(&["dgst", "-fips-fingerprint"]);
            let defaults = if algorithm == Algorithm::Sha256 {
                compare(oracle, &default, None) + compare(oracle, &fingerprint, None)
            } else {
                0
            };
            compare(oracle, &command, None) + defaults
        },
    );
}

/// Stderr without the oracle's error-stack lines, which oxi-ssl does not
/// print.
fn readable(stderr: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter(|line| {
            let hex = line.bytes().take_while(u8::is_ascii_hexdigit).count();
            !(hex > 0 && line[hex..].starts_with(":error:"))
        })
        .map(str::to_string)
        .collect()
}

/// Runs `args` through a 4.1 oracle and oxi-ssl over `stdin`, or over every
/// file with no `stdin`, and asserts that the exit codes, stdout, and the
/// readable stderr lines match, for a run that fails as well as one that
/// does not.
fn compare_all(oracle: &Oracle, args: &[String], stdin: Option<&[u8]>) -> usize {
    let mut full = args.to_vec();
    if stdin.is_none() {
        full.extend(files().names.iter().cloned());
    }
    let input = stdin.unwrap_or_default();
    let theirs = run(&oracle.path, &full, input);
    let ours = run(oxi_ssl(), &full, input);
    assert_eq!(
        (
            ours.status.code(),
            to_hex(&ours.stdout),
            readable(&ours.stderr)
        ),
        (
            theirs.status.code(),
            to_hex(&theirs.stdout),
            readable(&theirs.stderr)
        ),
        "{}: {args:?}",
        oracle.version
    );
    1
}

/// cSHAKE, CSHAKE-KECCAK, NULL and ML-DSA-MU against each 4.1 oracle: each
/// over every file and stdin, under its name as a command, with and without
/// `-xoflen`, in each output format, and through `-hmac`, which takes only
/// NULL. ML-DSA-MU, which needs a key `dgst` cannot give, fails on every
/// input that is not empty. OpenSSL 3.5 has none of them but KECCAK-KMAC,
/// which it prints under another name.
#[test]
fn the_digests_beyond_the_hash_functions_match_4_1() {
    let oracles: Vec<Oracle> = oxi_ssl_conformance::oracles()
        .into_iter()
        .filter(|oracle| {
            let target = oracle.at_least(4, 1);
            if !target {
                eprintln!(
                    "SKIP: dgst beyond the hash functions: {} is older than 4.1",
                    oracle.version
                );
            }
            target
        })
        .collect();
    if oracles.is_empty() {
        eprintln!("SKIP: dgst beyond the hash functions: no 4.1 oracle");
        return;
    }
    for oracle in &oracles {
        let mut compared = 0;
        for digest in MessageDigest::OTHERS {
            let name = format!("-{}", digest.name().to_ascii_lowercase());
            let line = |extra: &[&str]| {
                let mut line = vec!["dgst".to_string(), name.clone()];
                line.extend(args(extra));
                line
            };
            compared += compare_all(oracle, &line(&[]), None)
                + compare_all(oracle, &line(&[]), Some(b"abc"))
                + compare_all(oracle, &line(&[]), Some(b""))
                + compare_all(oracle, &[digest.name().to_ascii_lowercase()], None)
                + compare_all(oracle, &line(&["-hmac", "key"]), None)
                + compare_all(oracle, &line(&["-hmac", "key"]), Some(b"abc"));
            for format in [&["-c"][..], &["-r"], &["-binary"], &["-c", "-r", "-hex"]] {
                compared += compare_all(oracle, &line(format), Some(&files().longest));
            }
            for len in XOF_LENGTHS.iter().map(usize::to_string).chain(["0".into()]) {
                compared += compare_all(oracle, &line(&["-xoflen", &len]), Some(b"abc"));
            }
        }
        println!(
            "dgst beyond the hash functions: {}: {compared} comparisons",
            oracle.version
        );
    }
}

/// A regular file of length 0 that holds bytes, as `/proc/version` does,
/// is read to its end, as each oracle reads it, by `dgst` signing the
/// message itself and by `cms -sign`, which give the oracle's bytes; and
/// `/proc/self/pagemap`, which never ends, fails `dgst` with exit 1 and no
/// line but the oracle's error stack, as in 4.1.1, where oxi-ssl stops at
/// 16 MiB.
#[cfg(target_os = "linux")]
#[test]
fn a_file_of_length_0_is_read_to_its_end() {
    let files = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rust")
        .join("app-cases")
        .join("files");
    let text = |path: PathBuf| path.to_string_lossy().into_owned();
    let key = text(files.join("keys").join("ED25519.pem"));
    let signer = text(files.join("cms").join("certs").join("ED25519.pem"));
    let signer_key = text(files.join("cms").join("keys").join("ED25519.pem"));
    let lines: Vec<Vec<String>> = vec![
        args(&["dgst", "-sign", &key, "-hex", "/proc/version"]),
        args(&["dgst", "-sign", &key, "-hex", "/proc/self/pagemap"]),
        args(&[
            "cms",
            "-sign",
            "-signer",
            &signer,
            "-inkey",
            &signer_key,
            "-in",
            "/proc/version",
            "-nodetach",
            "-no_signing_time",
            "-binary",
            "-outform",
            "DER",
        ]),
    ];
    let shown = |output: Output| {
        let errors: Vec<String> = String::from_utf8_lossy(&output.stderr)
            .lines()
            .filter(|line| !line.contains(":error:"))
            .map(str::to_string)
            .collect();
        (output.status.code(), output.stdout, errors)
    };
    let oracles: Vec<Oracle> = oxi_ssl_conformance::oracles()
        .into_iter()
        .filter(|oracle| oracle.at_least(4, 1))
        .collect();
    for oracle in &oracles {
        for line in &lines {
            let ours = shown(run(oxi_ssl(), line, b""));
            let theirs = shown(run(&oracle.path, line, b""));
            assert_eq!(ours, theirs, "{}: {line:?}", oracle.version);
        }
    }
    eprintln!(
        "files of length 0: {} lines against {} oracles",
        lines.len(),
        oracles.len()
    );
}

/// A `-signature` file is read no further than the key's longest
/// signature, by oxi-ssl as by each oracle: an ECDSA signature of the
/// longest length on each curve, made by the oracle, verifies with a byte
/// after it, and a shorter one with a byte after it is no DER
/// ECDSA-Sig-Value, which both call an error verifying, exit 1.
#[test]
fn a_byte_after_an_ecdsa_signature_is_read_only_within_the_longest() {
    let keys = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rust")
        .join("app-cases")
        .join("files")
        .join("keys");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli_dgst_trailing");
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let text = |path: &Path| path.to_string_lossy().into_owned();
    let message = text(&keys.join("msg.txt"));
    let mut compared = 0;
    for oracle in oxi_ssl_conformance::oracles() {
        for (curve, longest) in [("P-256", 72), ("P-384", 104), ("P-521", 139)] {
            let signature = dir.join(format!("{curve}.sig"));
            let sign = args(&["dgst", "-sha256", "-sign"])
                .into_iter()
                .chain([text(&keys.join(format!("{curve}.pem")))])
                .chain(args(&["-out"]))
                .chain([text(&signature), message.clone()])
                .collect::<Vec<_>>();
            let (mut long, mut short) = (None, None);
            for _ in 0..400 {
                assert!(
                    run(&oracle.path, &sign, b"").status.success(),
                    "{curve} signs"
                );
                let made = fs::read(&signature).expect("signature");
                if made.len() == longest {
                    long = long.or(Some(made));
                } else {
                    short = short.or(Some(made));
                }
                if long.is_some() && short.is_some() {
                    break;
                }
            }
            for (made, verdict) in [(long, "Verified OK\n"), (short, "")] {
                let mut made = made.unwrap_or_else(|| panic!("{curve}: no signature of each kind"));
                made.push(0);
                let trailing = dir.join(format!("{curve}.trailing.sig"));
                fs::write(&trailing, &made).expect("written");
                let verify = args(&["dgst", "-sha256", "-verify"])
                    .into_iter()
                    .chain([text(&keys.join(format!("{curve}.pub")))])
                    .chain(args(&["-signature"]))
                    .chain([text(&trailing), message.clone()])
                    .collect::<Vec<_>>();
                let shown = |output: Output| {
                    let errors: Vec<String> = String::from_utf8_lossy(&output.stderr)
                        .lines()
                        .filter(|line| !line.contains(":error:"))
                        .map(str::to_string)
                        .collect();
                    (output.status.code(), output.stdout, errors)
                };
                let ours = shown(run(oxi_ssl(), &verify, b""));
                let theirs = shown(run(&oracle.path, &verify, b""));
                assert_eq!(
                    ours,
                    theirs,
                    "{}: {curve}, {} bytes",
                    oracle.version,
                    made.len()
                );
                assert_eq!(ours.1, verdict.as_bytes(), "{curve}, {} bytes", made.len());
                compared += 1;
            }
        }
    }
    eprintln!("ECDSA signatures with a byte after them: {compared} compared");
}

/// Command lines whose arguments are bytes that are not UTF-8, and files
/// that do not open, run in a folder of such files. The oracle takes every
/// argument as the bytes given, so the exit code, stdout, and the readable
/// stderr lines must match. Unix only: Windows hands a program UTF-16
/// arguments and has no file modes.
#[cfg(unix)]
mod byte_arguments {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::process::Output;

    use super::{CommandDeadline, Oracle, fs, oxi_ssl};

    /// The files of the folder the commands run in, by their names.
    const FILES: &[(&[u8], &[u8])] = &[
        (b"f\xff.txt", b"abc"),
        (b"\xfe", b""),
        (b"plain.txt", b"The quick brown fox"),
        (b"a\nb", b"abc"),
        (b"a\\b\nc", b"x"),
        (b"\n", b""),
        (b"a\rb", b"y"),
        (b"a\\b", b"z"),
    ];

    /// The folder, made once for every test that runs in it. A file system
    /// that takes only UTF-8 names, as APFS does, gets none of the other
    /// files, and both binaries then see the same folder.
    fn folder() -> PathBuf {
        static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        DIR.get_or_init(|| {
            let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli_dgst_byte_arguments");
            fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
            let any_bytes = takes_names_that_are_not_utf8(&dir);
            for (name, body) in FILES {
                if !any_bytes && std::str::from_utf8(name).is_err() {
                    println!(
                        "SKIP file {}: the file system takes only UTF-8 names",
                        name.escape_ascii()
                    );
                    continue;
                }
                super::write_atomically(&dir.join(OsStr::from_bytes(name)), body);
            }
            dir
        })
        .clone()
    }

    /// Whether the file system holding `dir` takes a name that is not UTF-8.
    fn takes_names_that_are_not_utf8(dir: &Path) -> bool {
        let probe = dir.join(OsStr::from_bytes(b"probe\xff"));
        if fs::write(&probe, b"").is_err() {
            return false;
        }
        fs::remove_file(&probe).unwrap_or_else(|err| panic!("{}: {err}", probe.display()));
        true
    }

    fn run(binary: &Path, dir: &Path, args: &[&[u8]]) -> Output {
        std::process::Command::new(binary)
            .current_dir(dir)
            .env("OPENSSL_CONF", "/dev/null")
            .args(args.iter().map(|arg| OsStr::from_bytes(arg)))
            .output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", binary.display()))
    }

    /// Stderr without the oracle's error-stack lines, which oxi-ssl does
    /// not print.
    fn readable(stderr: &[u8]) -> Vec<&[u8]> {
        stderr
            .split(|&byte| byte == b'\n')
            .filter(|line| {
                let hex = line
                    .iter()
                    .take_while(|byte| byte.is_ascii_hexdigit())
                    .count();
                !(hex > 0 && line[hex..].starts_with(b":error:"))
            })
            .collect()
    }

    fn compare(oracle: &Oracle, dir: &Path, args: &[&[u8]]) {
        let theirs = run(&oracle.path, dir, args);
        let ours = run(oxi_ssl(), dir, args);
        let shown: Vec<String> = args
            .iter()
            .map(|arg| String::from_utf8_lossy(arg).into_owned())
            .collect();
        assert_eq!(
            (
                ours.status.code(),
                ours.stdout.escape_ascii().to_string(),
                readable(&ours.stderr)
                    .iter()
                    .map(|line| line.escape_ascii().to_string())
                    .collect::<Vec<_>>()
            ),
            (
                theirs.status.code(),
                theirs.stdout.escape_ascii().to_string(),
                readable(&theirs.stderr)
                    .iter()
                    .map(|line| line.escape_ascii().to_string())
                    .collect::<Vec<_>>()
            ),
            "{}: {shown:?}",
            oracle.version
        );
    }

    /// The command lines, each run by both binaries.
    pub(super) const LINES: &[&[&[u8]]] = &[
        &[b"dgst", b"-sha256", b"f\xff.txt", b"\xfe"],
        &[b"dgst", b"-sha256", b"-r", b"f\xff.txt"],
        &[b"dgst", b"-sha256", b"-c", b"f\xff.txt", b"missing\xff"],
        &[b"dgst", b"-sha256", b"-hmac", b"\xff\xfe", b"plain.txt"],
        &[b"dgst", b"-sha256", b"-hmac\xff", b"plain.txt"],
        &[b"dgst", b"-sha256", b"-out", b"o\xff/x", b"plain.txt"],
        &[
            b"sha256",
            b"-mac",
            b"HMAC",
            b"-macopt",
            b"key:\xff",
            b"plain.txt",
        ],
        &[b"pkey", b"-in", b"missing\xff.pem"],
        &[b"pkey", b"-in", b"f\xff.txt"],
        &[b"rand", b"-hex", b"4\xff"],
    ];

    /// `dgst -r` escapes a newline in a file name as coreutils does, and
    /// leaves every other byte as it is; the other layouts escape nothing.
    #[test]
    fn coreutils_names_are_escaped_as_the_oracle_escapes_them() {
        let oracles = oxi_ssl_conformance::oracles();
        if oracles.is_empty() {
            eprintln!("SKIP: escaped names: no `openssl` oracle");
            return;
        }
        let dir = folder();
        let key = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../rust/app-cases/files/keys/ED25519.pem");
        fs::copy(&key, dir.join("ed.pem")).unwrap_or_else(|err| panic!("{}: {err}", key.display()));
        let lines: &[&[&[u8]]] = &[
            &[
                b"dgst", b"-sha256", b"-r", b"a\nb", b"a\\b\nc", b"\n", b"a\rb", b"a\\b",
            ],
            &[b"dgst", b"-sha1", b"-c", b"-r", b"a\nb"],
            &[b"dgst", b"-sha1", b"-r", b"-c", b"a\nb"],
            &[b"dgst", b"-sha1", b"a\nb", b"a\\b\nc"],
            &[b"dgst", b"-shake128", b"-xoflen", b"4", b"-r", b"a\nb"],
            &[b"dgst", b"-sign", b"ed.pem", b"-hex", b"-r", b"a\nb"],
            &[b"dgst", b"-sign", b"ed.pem", b"-hex", b"a\nb"],
        ];
        for oracle in &oracles {
            for line in lines {
                compare(oracle, &dir, line);
            }
            println!("escaped names: {}: {} lines", oracle.version, lines.len());
        }
    }

    /// A key or input file its owner may not read. The oracle names no
    /// reason for a key file it cannot read, and does for an input.
    #[test]
    fn unreadable_files_are_reported_as_the_oracle_reports_them() {
        use std::os::unix::fs::PermissionsExt;
        let oracles = oxi_ssl_conformance::oracles();
        if oracles.is_empty() {
            eprintln!("SKIP: unreadable files: no `openssl` oracle");
            return;
        }
        let dir = folder();
        let locked = dir.join("locked.pem");
        // A run before this one left it unreadable.
        let _ = fs::remove_file(&locked);
        fs::write(&locked, b"-----BEGIN PRIVATE KEY-----\n").unwrap_or_else(|err| panic!("{err}"));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))
            .unwrap_or_else(|err| panic!("{err}"));
        if fs::read(&locked).is_ok() {
            eprintln!("SKIP: unreadable files: this user reads every file");
            return;
        }
        let lines: &[&[&[u8]]] = &[
            &[b"pkey", b"-in", b"locked.pem"],
            &[b"pkey", b"-pubin", b"-in", b"locked.pem"],
            &[b"dgst", b"-sha256", b"locked.pem", b"plain.txt"],
            &[b"dgst", b"-sign", b"locked.pem", b"plain.txt"],
            &[
                b"pkeyutl",
                b"-sign",
                b"-inkey",
                b"locked.pem",
                b"-in",
                b"plain.txt",
            ],
            &[
                b"pkeyutl",
                b"-verify",
                b"-inkey",
                b"locked.pem",
                b"-in",
                b"plain.txt",
                b"-sigfile",
                b"plain.txt",
            ],
            &[
                b"dgst",
                b"-sha256",
                b"-mac",
                b"HMAC",
                b"-macopt",
                b"keyfile:locked.pem",
                b"plain.txt",
            ],
        ];
        for oracle in oracles.iter().filter(|oracle| oracle.at_least(4, 1)) {
            for line in lines {
                compare(oracle, &dir, line);
            }
            println!(
                "unreadable files: {}: {} lines",
                oracle.version,
                lines.len()
            );
        }
    }

    #[test]
    fn arguments_are_taken_as_the_bytes_given() {
        let oracles = oxi_ssl_conformance::oracles();
        if oracles.is_empty() {
            eprintln!("SKIP: byte arguments: no `openssl` oracle");
            return;
        }
        let dir = folder();
        for oracle in &oracles {
            let mut compared = 0;
            for line in LINES {
                // 3.5 words a key it cannot decode differently
                // (docs/research/cli-keys.md); the bytes are the same.
                if line.first() == Some(&&b"pkey"[..]) && !oracle.at_least(4, 1) {
                    continue;
                }
                compare(oracle, &dir, line);
                compared += 1;
            }
            println!("byte arguments: {}: {compared} lines", oracle.version);
        }
    }
}
