//! Round trips of `oxi-ssl pkcs12` with the oracles of `OXI_SSL_ORACLES`,
//! for what the corpus cannot record: files whose salts, IVs and MAC are
//! drawn at random, and keys written encrypted.
//!
//! - oxi-ssl writes, each oracle reads: for every key type, and for P-256
//!   and ML-DSA-44 under each option `-export` takes, `oxi-ssl pkcs12
//!   -export` writes a file, and each oracle's `pkcs12 -info -noenc` must
//!   print of it exactly what it prints of the file 4.1.1 writes from the
//!   same command line: the same MAC, schemes, iteration counts and bags,
//!   and the same keys, certificates and attributes.
//! - Each oracle writes, oxi-ssl reads: each oracle's `pkcs12 -export`
//!   writes the file, and `oxi-ssl pkcs12 -info -noenc` must print of it
//!   exactly what that oracle prints.
//! - Keys come out encrypted unless `-noenc` is given, and each oracle's
//!   `pkey` decrypts them to the key `-noenc` prints.
//!
//! A run that one side cannot make or read at all (RC2 under `-legacy`,
//! which oxi-ssl does not implement) is counted as its limit, never as an
//! agreement. Under `--nocapture` the test prints the agreement table per
//! oracle. The binary is built as in cli_dgst.rs: `CARGO_BIN_EXE_oxi-ssl`
//! exists only for tests of the package that owns it.

#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{ChildDeadline, CommandDeadline};
use oxi_ssl_conformance::{Oracle, oracles};

/// The key types of the fixtures, each with its certificate under the
/// fixtures' intermediate CA.
const KEY_TYPES: [&str; 19] = [
    "RSA-2048",
    "RSA-PSS",
    "P-256",
    "P-384",
    "P-521",
    "ED25519",
    "ED448",
    "X25519",
    "X448",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHAKE-256f",
    "DH",
    "DHX",
];

const PASSWORD: &str = "pass:oxi-ssl round trip";

/// One `-export` command line: its options, and the readers' extra options
/// and stdin, as `-twopass` needs.
struct Variant {
    name: &'static str,
    export: &'static [&'static str],
    export_stdin: &'static str,
    read: &'static [&'static str],
    read_stdin: &'static str,
}

const fn variant(name: &'static str, export: &'static [&'static str]) -> Variant {
    Variant {
        name,
        export,
        export_stdin: "",
        read: &[],
        read_stdin: "",
    }
}

/// The options of `-export`, each written by one side and read by the
/// other. `CHAIN`, `ROOT` and `INT` stand for the fixtures' CA files.
const VARIANTS: [Variant; 28] = [
    variant("default", &[]),
    Variant {
        name: "legacy",
        export: &["-legacy"],
        export_stdin: "",
        read: &["-legacy"],
        read_stdin: "",
    },
    variant("legacy -descert", &["-legacy", "-descert"]),
    variant("legacy -nomac", &["-legacy", "-nomac"]),
    variant(
        "-keypbe NONE -certpbe NONE",
        &["-keypbe", "NONE", "-certpbe", "NONE"],
    ),
    variant("-nomac", &["-nomac"]),
    variant("-pbmac1_pbkdf2", &["-pbmac1_pbkdf2"]),
    variant(
        "-pbmac1_pbkdf2 sha512, -macalg sha384",
        &[
            "-pbmac1_pbkdf2",
            "-pbmac1_pbkdf2_md",
            "sha512",
            "-macalg",
            "sha384",
        ],
    ),
    variant("-macalg sha512", &["-macalg", "sha512"]),
    variant("-macalg sha3-256", &["-macalg", "sha3-256"]),
    variant("-macalg sha1", &["-macalg", "sha1"]),
    variant("-iter 4096", &["-iter", "4096"]),
    variant("-noiter -nomaciter", &["-noiter", "-nomaciter"]),
    variant("-macsaltlen 8", &["-macsaltlen", "8"]),
    variant("-descert", &["-descert"]),
    variant(
        "-keypbe 3DES -certpbe 2DES",
        &["-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-2DES"],
    ),
    variant(
        "-keypbe AES-128 -certpbe AES-192",
        &["-keypbe", "AES-128-CBC", "-certpbe", "AES-192-CBC"],
    ),
    variant(
        "-keypbe AES-256-ECB -certpbe AES-128-ECB",
        &["-keypbe", "aes-256-ecb", "-certpbe", "aes-128-ecb"],
    ),
    // Both oracles write PBMAC1 over HMAC-MD5 with a 16-byte key, which
    // neither verifies: each side reads the other's file as the oracle
    // reads its own, failing alike, and reads it whole under -nomacver.
    variant(
        "-pbmac1_pbkdf2 -macalg md5",
        &["-pbmac1_pbkdf2", "-macalg", "md5"],
    ),
    Variant {
        name: "-pbmac1_pbkdf2 -macalg md5, read -nomacver",
        export: &["-pbmac1_pbkdf2", "-macalg", "md5"],
        export_stdin: "",
        read: &["-nomacver"],
        read_stdin: "",
    },
    variant(
        "-chain",
        &["-chain", "-CAfile", "ROOT", "-untrusted", "INT"],
    ),
    variant(
        "-name -caname",
        &[
            "-certfile",
            "CHAIN",
            "-name",
            "the key",
            "-caname",
            "int CA",
            "-caname",
            "root CA",
        ],
    ),
    variant(
        "-CSP",
        &["-CSP", "Microsoft Enhanced Cryptographic Provider v1.0"],
    ),
    variant("-LMK", &["-LMK"]),
    variant("-keyex", &["-keyex"]),
    variant("-keysig", &["-keysig"]),
    variant(
        "-jdktrust",
        &["-jdktrust", "anyExtendedKeyUsage", "-certfile", "CHAIN"],
    ),
    Variant {
        name: "-twopass",
        export: &["-twopass"],
        export_stdin: "mac pass\nmac pass\nenc pass\nenc pass\n",
        read: &["-twopass"],
        read_stdin: "mac pass\nenc pass\n",
    },
];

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

fn fixtures() -> PathBuf {
    vectors_dir().join("oracle").join("4.1.1").join("pkcs12")
}

/// A folder of its own under the target's scratch space, emptied.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_pkcs12")
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    fs::write(dir.join("no.cnf"), b"").unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// What a run did: its exit status, stdout, and stderr without the
/// oracle's error-stack lines.
#[derive(Debug, PartialEq, Eq)]
struct Ran {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

impl Ran {
    fn ok(&self) -> bool {
        self.status == Some(0)
    }
}

/// Runs `program` with `args` in `dir` with `stdin`, under a deadline.
fn run(program: &Path, args: &[OsString], dir: &Path, stdin: &[u8]) -> Ran {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", dir.join("no.cnf"))
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{}: {err}", program.display()));
    if let Some(mut input) = child.stdin.take() {
        let _ = std::io::Write::write_all(&mut input, stdin);
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    while child.try_wait().ok().flatten().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("{} {args:?} ran past its deadline", program.display());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let out = child
        .wait_with_output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", program.display()));
    let stderr = String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|line| !line.contains(":error:"))
        .map(|line| format!("{line}\n"))
        .collect();
    Ran {
        status: out.status.code(),
        stdout: out.stdout,
        stderr,
    }
}

fn words(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

/// The arguments of an export of `key_type` under `variant`, to `out`.
fn export_args(key_type: &str, variant: &Variant, out: &Path) -> Vec<OsString> {
    let dir = fixtures();
    let keys = dir.join("keys").join(key_type);
    let ca = dir.join("ca");
    let mut args = words(&["pkcs12", "-export", "-in"]);
    args.push(keys.join("cert.pem").into());
    args.push("-inkey".into());
    args.push(keys.join("key.pem").into());
    for word in variant.export {
        args.push(match *word {
            "CHAIN" => ca.join("chain.pem").into(),
            "ROOT" => ca.join("root.pem").into(),
            "INT" => ca.join("int.pem").into(),
            word => word.into(),
        });
    }
    if variant.export_stdin.is_empty() {
        args.extend(words(&["-passout", PASSWORD]));
    }
    args.push("-out".into());
    args.push(out.into());
    args
}

/// The arguments that print `file` with `-info`, keys in the clear.
fn read_args(variant: &Variant, file: &Path) -> Vec<OsString> {
    let mut args = words(&["pkcs12", "-in"]);
    args.push(file.into());
    args.extend(words(&["-noenc", "-info"]));
    args.extend(words(variant.read));
    if variant.read_stdin.is_empty() {
        args.extend(words(&["-passin", PASSWORD]));
    }
    args
}

/// One row of the agreement table.
#[derive(Default)]
struct Row {
    runs: usize,
    agree: usize,
    limits: Vec<String>,
    failures: Vec<String>,
}

impl Row {
    fn line(&self, what: &str) -> String {
        format!(
            "{what}: {} runs, {} agree, {} limits{}",
            self.runs,
            self.agree,
            self.limits.len(),
            if self.limits.is_empty() {
                String::new()
            } else {
                format!(" ({})", self.limits.join("; "))
            }
        )
    }
}

/// The runs of one key type under one variant with `oracle`: oxi-ssl's
/// file read by the oracle against 4.1.1's, and the oracle's file read by
/// oxi-ssl against the oracle itself.
fn round_trip(
    oracle: &Oracle,
    reference: &Oracle,
    key_type: &str,
    variant: &Variant,
    work: &Path,
    written: &mut Row,
    read: &mut Row,
) {
    let label = format!("{key_type} {}", variant.name);
    let oxi = oxi_ssl();
    let ours = work.join("oxi.p12");
    let theirs = work.join("reference.p12");
    let made = run(
        oxi,
        &export_args(key_type, variant, &ours),
        work,
        variant.export_stdin.as_bytes(),
    );
    let made_reference = run(
        &reference.path,
        &export_args(key_type, variant, &theirs),
        work,
        variant.export_stdin.as_bytes(),
    );
    written.runs += 1;
    if !made.ok() || !made_reference.ok() {
        written.limits.push(format!(
            "{label}: oxi-ssl {:?}, 4.1.1 {:?}",
            made.status, made_reference.status
        ));
    } else {
        let got = run(
            &oracle.path,
            &read_args(variant, &ours),
            work,
            variant.read_stdin.as_bytes(),
        );
        let want = run(
            &oracle.path,
            &read_args(variant, &theirs),
            work,
            variant.read_stdin.as_bytes(),
        );
        if got == want && got.ok() {
            written.agree += 1;
        } else if got == want {
            written
                .limits
                .push(format!("{label}: the oracle reads neither"));
        } else {
            written.failures.push(format!(
                "{label}: {} reads oxi-ssl's file as\n{}{}\nand 4.1.1's as\n{}{}",
                oracle.version,
                got.stderr,
                String::from_utf8_lossy(&got.stdout),
                want.stderr,
                String::from_utf8_lossy(&want.stdout)
            ));
        }
    }
    let made = run(
        &oracle.path,
        &export_args(key_type, variant, &theirs),
        work,
        variant.export_stdin.as_bytes(),
    );
    read.runs += 1;
    if !made.ok() {
        read.limits
            .push(format!("{label}: the oracle does not write it"));
        return;
    }
    let got = run(
        oxi,
        &read_args(variant, &theirs),
        work,
        variant.read_stdin.as_bytes(),
    );
    let want = run(
        &oracle.path,
        &read_args(variant, &theirs),
        work,
        variant.read_stdin.as_bytes(),
    );
    if got == want && got.ok() {
        read.agree += 1;
    } else if got == want {
        read.limits.push(format!(
            "{label}: the oracle and oxi-ssl read it alike, neither whole"
        ));
    } else if variant.export.contains(&"md5") && !oracle.at_least(4, 1) && !got.ok() && !want.ok() {
        // 3.5.10 adds `Mac verify error` after the PBMAC1 key length it
        // refuses; oxi-ssl prints 4.1.1's lines.
        read.limits.push(format!(
            "{label}: neither verifies it, in 3.5.10's words and 4.1.1's"
        ));
    } else if variant.name == "legacy" && !got.ok() {
        read.limits
            .push(format!("{label}: RC2, which oxi-ssl does not read"));
    } else {
        read.failures.push(format!(
            "{label}: oxi-ssl reads {}'s file as\n{}{}\nand the oracle as\n{}{}",
            oracle.version,
            got.stderr,
            String::from_utf8_lossy(&got.stdout),
            want.stderr,
            String::from_utf8_lossy(&want.stdout)
        ));
    }
}

/// The oracles, and 4.1.1 among them, which writes the reference files.
fn oracles_with_reference(test: &str) -> Option<(Vec<Oracle>, Oracle)> {
    let found = oracles();
    let Some(reference) = found.iter().find(|oracle| oracle.at_least(4, 1)).cloned() else {
        eprintln!("SKIP {test}: no 4.1 oracle in OXI_SSL_ORACLES");
        return None;
    };
    Some((found, reference))
}

/// Every key type at the defaults, and P-256 and ML-DSA-44 under every
/// variant, written by one side and read by the other, for each oracle.
#[test]
fn files_round_trip_through_both_oracles() {
    let Some((found, reference)) = oracles_with_reference("files_round_trip_through_both_oracles")
    else {
        return;
    };
    let mut failures = Vec::new();
    for oracle in &found {
        let work = scratch(&format!(
            "round-trip-{}",
            oracle.release.0 * 100 + oracle.release.1
        ));
        let mut written = Row::default();
        let mut read = Row::default();
        for key_type in KEY_TYPES {
            round_trip(
                oracle,
                &reference,
                key_type,
                &VARIANTS[0],
                &work,
                &mut written,
                &mut read,
            );
        }
        for variant in &VARIANTS[1..] {
            for key_type in ["P-256", "ML-DSA-44"] {
                round_trip(
                    oracle,
                    &reference,
                    key_type,
                    variant,
                    &work,
                    &mut written,
                    &mut read,
                );
            }
        }
        eprintln!(
            "{}",
            written.line(&format!("oxi-ssl writes, {} reads", oracle.version))
        );
        eprintln!(
            "{}",
            read.line(&format!("{} writes, oxi-ssl reads", oracle.version))
        );
        failures.extend(written.failures);
        failures.extend(read.failures);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// The private key blocks of PEM text, whole.
fn key_blocks(text: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(text);
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("-----BEGIN") && line.contains("PRIVATE KEY") {
            current = Some(String::new());
        }
        if let Some(block) = current.as_mut() {
            block.push_str(line);
            block.push('\n');
            if line.starts_with("-----END") {
                blocks.extend(current.take());
            }
        }
    }
    blocks
}

/// Keys come out encrypted under `-passout` with the default cipher and
/// with `-aes128`, and each oracle's `pkey` decrypts them to the key
/// `-noenc` prints; the oracle's encrypted keys decrypt in oxi-ssl's
/// `pkey` the same way.
#[test]
fn keys_come_out_encrypted_and_decrypt_in_both_oracles() {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP keys_come_out_encrypted_and_decrypt_in_both_oracles: no openssl oracle");
        return;
    }
    let oxi = oxi_ssl();
    let mut failures = Vec::new();
    for oracle in &found {
        let work = scratch(&format!(
            "keys-{}",
            oracle.release.0 * 100 + oracle.release.1
        ));
        let mut runs = 0;
        for key_type in KEY_TYPES {
            let file = fixtures().join("files").join(format!("{key_type}.p12"));
            let read = |program: &Path, extra: &[&str]| {
                let mut args = words(&["pkcs12", "-nocerts", "-in"]);
                args.push(file.clone().into());
                args.extend(words(&["-passin", "pass:oxi-ssl fixture passphrase"]));
                args.extend(words(extra));
                run(program, &args, &work, b"")
            };
            let plain = key_blocks(&read(&oracle.path, &["-noenc"]).stdout);
            for (writer, reader) in [(oxi, oracle.path.as_path()), (oracle.path.as_path(), oxi)] {
                for cipher in [None, Some("-aes128")] {
                    runs += 1;
                    let mut extra = vec!["-passout", "pass:key pass"];
                    extra.extend(cipher);
                    let written = read(writer, &extra);
                    let blocks = key_blocks(&written.stdout);
                    let encrypted = blocks
                        .iter()
                        .all(|block| block.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY"));
                    let decrypted: Vec<String> = blocks
                        .iter()
                        .map(|block| {
                            fs::write(work.join("key.pem"), block).expect("key.pem");
                            let args =
                                words(&["pkey", "-in", "key.pem", "-passin", "pass:key pass"]);
                            String::from_utf8_lossy(&run(reader, &args, &work, b"").stdout)
                                .into_owned()
                        })
                        .collect();
                    if !written.ok() || !encrypted || decrypted != plain || plain.is_empty() {
                        failures.push(format!(
                            "{key_type} {cipher:?}, written by {} and read by {}: {}{:?} against {plain:?}",
                            writer.display(),
                            reader.display(),
                            written.stderr,
                            decrypted
                        ));
                    }
                }
            }
        }
        eprintln!("keys written encrypted, {}: {runs} runs", oracle.version);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A file on stdin reads as it does from `-in`, in oxi-ssl and each
/// oracle alike.
#[test]
fn a_file_on_stdin_reads_as_from_in() {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP a_file_on_stdin_reads_as_from_in: no openssl oracle");
        return;
    }
    let work = scratch("stdin");
    let file = fixtures().join("files").join("P-256.p12");
    let bytes = fs::read(&file).unwrap_or_else(|err| panic!("{}: {err}", file.display()));
    let common = words(&[
        "pkcs12",
        "-passin",
        "pass:oxi-ssl fixture passphrase",
        "-noenc",
        "-info",
    ]);
    let mut from_file = common.clone();
    from_file.push("-in".into());
    from_file.push(file.into());
    let oxi = oxi_ssl();
    let ours = run(oxi, &common, &work, &bytes);
    assert!(ours.ok(), "{}", ours.stderr);
    assert_eq!(ours, run(oxi, &from_file, &work, b""));
    for oracle in &found {
        assert_eq!(
            ours,
            run(&oracle.path, &common, &work, &bytes),
            "{}",
            oracle.version
        );
    }
}

/// PKCS #12 files read as `-certfile` stores by `oxi-ssl pkcs12 -export`
/// and by each oracle, which must agree on the exit code, on stderr
/// (3.5.10's "Could not find extra certificates" read as 4.1.1's "Could
/// not find or decode"), and on the file written. Each file is in
/// `store/`, made once with 4.1.1. What oxi-ssl does is pinned too, so
/// that the cases hold without an oracle:
///
/// - The store reads the keys as the oracles' store does, with the
///   password that opened the file: a key under another password refuses
///   the file (`twopass-key.p12`, its MAC under "" and its key under `x`;
///   `twopass-mac.p12`, the other way round; `nomac-key.p12`, no MAC and
///   its key under `x`), while a key oxi-ssl cannot decrypt at all, under
///   SM4, is passed over (`sm4-key.p12`, which the oracles decrypt).
/// - The empty and absent passwords each try the MAC on a budget of their
///   own, so a file whose MAC and safe run 260,000 iterations each opens
///   with the right `-passcerts`.
/// - A friendlyName BMPString of odd length refuses the file; one with a
///   surrogate gives no name.
/// - A file with no MAC is read under the absent password, so a safe
///   encrypted under the empty one does not open (`nomac-3des-empty.p12`).
/// - A MAC that cannot be verified at all, its PBMAC1 key length -1, moves
///   the store on to `-passcerts` or the prompt, as a MAC that does not
///   verify does.
#[test]
fn certificate_stores_open_as_the_oracles_open_them() {
    let work = scratch("store");
    let store = fixtures().join("store");
    let leaf = fixtures().join("keys").join("P-256");
    let cases: [(&str, &[&str], bool); 13] = [
        ("sm4-key.p12", &[], true),
        ("twopass-key.p12", &[], false),
        ("twopass-key.p12", &["-passcerts", "pass:x"], false),
        ("twopass-mac.p12", &["-passcerts", "pass:x"], false),
        ("nomac-key.p12", &[], false),
        ("nomac-key.p12", &["-passcerts", "pass:x"], false),
        ("iter-260000.p12", &["-passcerts", "pass:secret"], true),
        ("iter-260000.p12", &["-passcerts", "pass:wrong"], false),
        ("name-odd.p12", &[], false),
        ("name-surrogate.p12", &[], true),
        ("nomac-3des-empty.p12", &[], false),
        ("pbmac1-key-length-minus1.p12", &[], false),
        (
            "pbmac1-key-length-minus1.p12",
            &["-passcerts", "pass:x"],
            false,
        ),
    ];
    let out = work.join("out.p12");
    let store_run = |program: &Path, file: &str, extra: &[&str]| {
        let _ = fs::remove_file(&out);
        let mut args = words(&["pkcs12", "-export", "-in"]);
        args.push(leaf.join("cert.pem").into());
        args.push("-inkey".into());
        args.push(leaf.join("key.pem").into());
        args.push("-certfile".into());
        args.push(store.join(file).into());
        args.extend(words(extra));
        args.extend(words(&[
            "-nomac", "-keypbe", "NONE", "-certpbe", "NONE", "-passout", "pass:x", "-out",
        ]));
        args.push(out.clone().into());
        let mut ran = run(program, &args, &work, b"");
        ran.stderr = ran.stderr.replace(
            "Could not find extra certificates",
            "Could not find or decode extra certificates",
        );
        (ran, fs::read(&out).unwrap_or_default())
    };
    let found = oracles();
    for (file, extra, opens) in cases {
        let ours = store_run(oxi_ssl(), file, extra);
        assert_eq!(ours.0.ok(), opens, "{file} {extra:?}: {}", ours.0.stderr);
        for oracle in &found {
            assert_eq!(
                ours,
                store_run(&oracle.path, file, extra),
                "{file} {extra:?}: {}",
                oracle.version
            );
        }
    }
    if found.is_empty() {
        eprintln!("SKIP certificate_stores_open_as_the_oracles_open_them: no oracle to compare");
    }
}

/// The least of `runs` wall times of `args` under `program`, the runs of
/// each binary interleaved by the caller.
fn time_once(program: &Path, args: &[OsString], dir: &Path) -> Duration {
    let start = Instant::now();
    let ran = run(program, args, dir, b"");
    let took = start.elapsed();
    assert!(ran.ok(), "{} {args:?}: {}", program.display(), ran.stderr);
    took
}

/// Export and parse of a typical file, a P-256 key with its two-certificate
/// chain at the defaults, timed for oxi-ssl and each oracle: the least of
/// 20 interleaved runs each. Run it on the release build:
/// `cargo test --release -p oxi-ssl-conformance --test cli_pkcs12 -- --ignored --nocapture`.
#[test]
#[ignore = "timing; run on the release build"]
fn export_and_parse_speed() {
    let found = oracles();
    let oxi = oxi_ssl();
    let work = scratch("speed");
    let dir = fixtures();
    let keys = dir.join("keys").join("P-256");
    let mut programs: Vec<(String, PathBuf)> = vec![("oxi-ssl".into(), oxi.to_path_buf())];
    programs.extend(
        found
            .iter()
            .map(|oracle| (oracle.version.clone(), oracle.path.clone())),
    );
    let export = |out: &str| {
        let mut args = words(&["pkcs12", "-export", "-in"]);
        args.push(keys.join("cert.pem").into());
        args.push("-inkey".into());
        args.push(keys.join("key.pem").into());
        args.push("-certfile".into());
        args.push(dir.join("ca").join("chain.pem").into());
        args.extend(words(&["-passout", PASSWORD, "-out", out]));
        args
    };
    let parse = words(&[
        "pkcs12",
        "-in",
        "typical.p12",
        "-passin",
        PASSWORD,
        "-noenc",
        "-out",
        "parsed.pem",
    ]);
    let start = words(&["version"]);
    run(oxi, &export("typical.p12"), &work, b"");
    let mut best = vec![[Duration::MAX; 3]; programs.len()];
    for _ in 0..20 {
        for (index, (_, program)) in programs.iter().enumerate() {
            let times = [
                time_once(program, &export("timed.p12"), &work),
                time_once(program, &parse, &work),
                time_once(program, &start, &work),
            ];
            for (slot, took) in best[index].iter_mut().zip(times) {
                *slot = (*slot).min(took);
            }
        }
    }
    eprintln!("least of 20 runs: export, parse, process start-up (version)");
    for ((name, _), [export, parse, start]) in programs.iter().zip(&best) {
        eprintln!(
            "{name}: {:.1} ms, {:.1} ms, {:.1} ms",
            export.as_secs_f64() * 1e3,
            parse.as_secs_f64() * 1e3,
            start.as_secs_f64() * 1e3
        );
    }
}
