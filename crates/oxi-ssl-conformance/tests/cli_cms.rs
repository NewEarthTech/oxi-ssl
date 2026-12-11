//! Differential tests of `oxi-ssl cms` and `smime` against the oracles.
//!
//! - The verdicts: every `cms -verify` and `cms -decrypt`/`smime -decrypt`
//!   run `scripts/cms-fixtures.sh` recorded from each oracle
//!   (`vectors/oracle/<version>/cms/verdicts.tsv` and `decrypt.tsv`) runs
//!   again through the `oxi-ssl` binary. A verification must pass or fail
//!   as the oracle's did, with the reasons it gave last; a decryption must
//!   write content of the same SHA-256, or fail with the oracle's last
//!   line. 4.1.1 is the parity target, so its runs must all agree but for
//!   the ones [`DIFFERENCES`] lists with their rule; 3.5.10's are counted.
//! - Round trips, with the live oracles of `OXI_SSL_ORACLES`: what
//!   `oxi-ssl cms` and `smime` sign and encrypt, for every key and
//!   recipient type, in S/MIME, DER, PEM and the streaming form, each
//!   oracle verifies and decrypts; and what each oracle signs and encrypts
//!   the same way, `oxi-ssl` verifies and decrypts. A run an oracle cannot
//!   make or read at all is counted as its limit, never as a failure.
//! - The streaming form of an encrypted message: `oxi-ssl` cuts its
//!   ciphertext into the segments 4.1.1 does.
//! - The key wrap a key agreement or KEM recipient is given: each oracle
//!   prints the one `-aes128-wrap`, `-aes192-wrap` or `-aes256-wrap` asked
//!   for.
//! - A message no one signed, refused by `cms` and `smime` as each oracle
//!   refuses it.
//! - S/MIME headers and base64 the oracles read in ways a simple reader
//!   would not: `oxi-ssl` and each oracle give each the same exit code.
//!
//! Under `--nocapture` the test prints the agreement table per oracle.
//! The binary is built as in cli_dgst.rs: `CARGO_BIN_EXE_oxi-ssl` exists
//! only for tests of the package that owns it.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl::hash::{Digest, Sha256};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{ChildDeadline, CommandDeadline};
use oxi_ssl_conformance::{Oracle, oracles};

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// Runs where oxi-ssl's verdict differs from 4.1.1's on purpose: a part of
/// the message's path, a part of the arguments (empty for any), and the
/// rule, which docs/research/cms-oracle.md gives in full.
const DIFFERENCES: &[(&str, &str, &str)] = &[
    (
        "noattr.der",
        "",
        "RFC 5652 section 5.4, RFC 8419 section 3: without attributes an EdDSA, ML-DSA or SLH-DSA signature covers the eContent the message carries",
    ),
    (
        "crafted/content-type-other.der",
        "",
        "RFC 5652 section 11.1: the content-type attribute matches the eContentType",
    ),
    (
        "crafted/algorithm-protection-",
        "",
        "RFC 6211 sections 2 and 3.1: one signed attribute naming the SignerInfo's algorithms",
    ),
    (
        "crafted/gcm-icvlen.der",
        "",
        "RFC 5084 section 3.2: the mac is aes-ICVlen bytes",
    ),
    (
        "crafted/gcm-mac4.der",
        "",
        "RFC 5084 section 3.2: a GCM tag is 12 to 16 bytes",
    ),
];

fn differs_by_rule(message: &str, args: &str) -> bool {
    DIFFERENCES
        .iter()
        .any(|(part, words, _)| message.contains(part) && args.contains(words))
}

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

fn cms_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("cms")
}

/// A folder of its own under the target's scratch space.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_cms")
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// What a run did: its exit status, stdout, and stderr.
struct Ran {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

/// Runs `program` with `args` in `dir`, with `stdin`. An argument that
/// names a fixture by its relative path, its components separated by `/`,
/// is joined from them.
fn run(program: &Path, args: &[&OsStr], dir: &Path, stdin: &[u8]) -> Ran {
    let args: Vec<std::ffi::OsString> = args
        .iter()
        .map(|arg| match arg.to_str() {
            Some(text) if text.contains('/') && !text.starts_with(['-', '/']) => {
                under(dir, text).into_os_string()
            }
            _ => arg.to_os_string(),
        })
        .collect();
    let mut child = Command::new(program)
        .args(&args)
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
    let out = child
        .wait_with_output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", program.display()));
    Ran {
        status: out.status.code(),
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// The paths a fixture list names under `dir`: the lists separate a
/// name's components with `/` on every platform.
fn under(dir: &Path, name: &str) -> PathBuf {
    name.split('/')
        .fold(dir.to_path_buf(), |path, part| path.join(part))
}

/// A fixture run's arguments as paths under `dir`: each word that names a
/// file under it, joined from its components.
fn arguments(dir: &Path, words: &str) -> Vec<std::ffi::OsString> {
    words
        .split_whitespace()
        .map(|word| {
            let path = under(dir, word);
            if !word.starts_with('-') && path.exists() {
                path.into_os_string()
            } else {
                word.into()
            }
        })
        .collect()
}

/// The reasons of the error-stack lines a run printed, each with its data
/// after `: `, joined by ` | `, as the fixture lists hold them.
fn reasons(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter(|line| line.contains(":error:"))
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let reason = fields.get(5)?;
            let data = fields
                .get(8..)
                .map(|rest| rest.join(":"))
                .unwrap_or_default();
            Some(if data.is_empty() {
                (*reason).to_string()
            } else {
                format!("{reason}: {data}")
            })
        })
        .collect()
}

/// Whether oxi-ssl's reasons say what the oracle's chain says last.
fn same_reasons(ours: &[String], chain: &str, version: &str) -> bool {
    let theirs: Vec<&str> = chain.split(" | ").collect();
    let Some(last) = ours.last() else {
        return false;
    };
    if last.starts_with("certificate verify error") && version != "4.1.1" {
        return chain.starts_with("certificate verify error");
    }
    if last == "illegal or unsupported padding mode" {
        return theirs.contains(&"illegal or unsupported padding mode");
    }
    theirs.ends_with(&ours.iter().map(String::as_str).collect::<Vec<_>>())
}

#[derive(Default)]
struct Tally {
    runs: AtomicUsize,
    agree: AtomicUsize,
    by_rule: AtomicUsize,
}

impl Tally {
    fn line(&self, what: &str) -> String {
        format!(
            "{what}: {} runs, {} agree, {} differ by rule",
            self.runs.load(Ordering::Relaxed),
            self.agree.load(Ordering::Relaxed),
            self.by_rule.load(Ordering::Relaxed)
        )
    }
}

/// Every verify run of both oracles' fixture lists, through `oxi-ssl cms
/// -verify`.
#[test]
fn verdicts_replay_through_the_command() {
    let binary = oxi_ssl();
    for version in VERSIONS {
        let dir = cms_dir(version);
        let work = scratch(&format!("verdicts-{version}"));
        fs::write(work.join("no.cnf"), b"").expect("no.cnf");
        let text = fs::read_to_string(dir.join("verdicts.tsv")).expect("verdicts.tsv");
        let tally = Tally::default();
        let failures = std::sync::Mutex::new(Vec::new());
        let lines: Vec<&str> = text.lines().collect();
        std::thread::scope(|scope| {
            for part in lines.chunks(lines.len().div_ceil(4).max(1)) {
                let (dir, work, tally, failures) = (&dir, &work, &tally, &failures);
                scope.spawn(move || {
                    for line in part {
                        let fields: Vec<&str> = line.split('\t').collect();
                        let (name, words, verdict) = (fields[0], fields[1], fields[2]);
                        let chain = fields.get(3).copied().unwrap_or_default();
                        let form = if name.ends_with(".pem") { "PEM" } else { "DER" };
                        let mut args: Vec<std::ffi::OsString> = vec![
                            "cms".into(),
                            "-verify".into(),
                            "-inform".into(),
                            form.into(),
                            "-binary".into(),
                            "-in".into(),
                            under(dir, name).into_os_string(),
                            "-out".into(),
                            work.join(format!("out-{}", tally.runs.load(Ordering::Relaxed)))
                                .into_os_string(),
                        ];
                        args.extend(arguments(dir, words));
                        let args: Vec<&OsStr> = args.iter().map(|arg| arg.as_os_str()).collect();
                        let ran = run(binary, &args, work, b"");
                        tally.runs.fetch_add(1, Ordering::Relaxed);
                        let ours = reasons(&ran.stderr);
                        let agrees = match verdict {
                            "OK" => ran.status == Some(0),
                            _ => ran.status == Some(4) && same_reasons(&ours, chain, version),
                        };
                        if agrees {
                            tally.agree.fetch_add(1, Ordering::Relaxed);
                        } else if differs_by_rule(name, words) {
                            tally.by_rule.fetch_add(1, Ordering::Relaxed);
                        } else if version == "4.1.1" {
                            failures.lock().expect("lock").push(format!(
                                "{name} {words}: oracle {verdict} {chain}, oxi-ssl {:?} {ours:?}",
                                ran.status
                            ));
                        }
                    }
                });
            }
        });
        eprintln!(
            "{}",
            tally.line(&format!("cms -verify, {version} verdicts"))
        );
        let failures = failures.into_inner().expect("lock");
        assert!(
            failures.is_empty(),
            "{} runs differ:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}

/// A SignedData no one signed: `cms -verify` and `smime -verify` refuse it
/// in DER and in S/MIME, whatever checks are turned off, with exit 4 and
/// the reason each oracle gives, and write no content.
#[test]
fn a_message_no_one_signed_is_refused_as_the_oracles_refuse_it() {
    let binary = oxi_ssl();
    let dir = cms_dir("4.1.1");
    let work = scratch("no-signers");
    fs::write(work.join("no.cnf"), b"").expect("no.cnf");
    let message = under(&dir, "crafted/no-signers.der");
    let mime = work.join("no-signers.eml");
    let mut args = words(&[&["cms", "-cmsout", "-inform", "DER", "-outform", "SMIME"]]);
    args.extend([
        OsStr::new("-in"),
        message.as_os_str(),
        OsStr::new("-out"),
        mime.as_os_str(),
    ]);
    let converted = run(binary, &args, &work, b"");
    assert_eq!(converted.status, Some(0), "{}", converted.stderr);
    let ca = under(&dir, "certs/ca.pem");
    let mut programs: Vec<(String, PathBuf)> = vec![("oxi-ssl".into(), binary.to_path_buf())];
    programs.extend(
        oracles()
            .into_iter()
            .map(|oracle| (oracle.version.clone(), oracle.path)),
    );
    for (command, why) in [("cms", "no signers"), ("smime", "no signatures on data")] {
        for (form, input) in [("DER", &message), ("SMIME", &mime)] {
            for checks in [
                &[
                    "-CAfile",
                    ca.to_str().expect("UTF-8 path"),
                    "-attime",
                    "1780272000",
                ][..],
                &["-noverify", "-nosigs"][..],
            ] {
                for (name, program) in &programs {
                    let out = work.join("content");
                    let _ = fs::remove_file(&out);
                    let args: Vec<&OsStr> = [command, "-verify", "-inform", form, "-in"]
                        .into_iter()
                        .map(OsStr::new)
                        .chain([input.as_os_str(), OsStr::new("-out"), out.as_os_str()])
                        .chain(checks.iter().map(OsStr::new))
                        .collect();
                    let ran = run(program, &args, &work, b"");
                    let what = format!("{name} {command} -inform {form} {checks:?}");
                    assert_eq!(ran.status, Some(4), "{what}: {}", ran.stderr);
                    assert_eq!(
                        reasons(&ran.stderr).last().map(String::as_str),
                        Some(why),
                        "{what}: {}",
                        ran.stderr
                    );
                    assert!(
                        fs::read(&out).unwrap_or_default().is_empty(),
                        "{what} wrote content"
                    );
                }
            }
        }
    }
}

/// `bytes` in base64, 64 symbols a line.
fn base64_lines(bytes: &[u8]) -> Vec<u8> {
    const SYMBOLS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = Vec::new();
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (at, &byte)| {
            word | u32::from(byte) << (16 - 8 * at)
        });
        for index in 0..4 {
            text.push(if index <= chunk.len() {
                SYMBOLS[((word >> (18 - 6 * index)) & 63) as usize]
            } else {
                b'='
            });
        }
    }
    let mut out = Vec::new();
    for line in text.chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out
}

/// S/MIME messages whose headers or base64 the oracles read in ways a
/// simple reader would not, each written around a fixture message: the
/// review's f2, f3 and f9, and the rules found around them (folded
/// headers carry parameters, never the value; only an empty line ends the
/// headers; an empty value is no type; the first `Content-Type` counts; a
/// `;` before a parameter's `=` is part of its name; base64 by
/// EVP_DecodeUpdate(3)'s rules).
fn mime_cases(dir: &Path) -> Vec<(&'static str, Vec<u8>)> {
    let attached = fs::read(under(dir, "sign/RSA/attached.der")).expect("attached.der");
    let detached = fs::read(under(dir, "sign/RSA/detached.der")).expect("detached.der");
    let body = base64_lines(&attached);
    let opaque = |name: &'static str, headers: &[u8], tail: &[u8]| {
        let mut text = headers.to_vec();
        text.extend_from_slice(&body[..body.len() - 1]);
        text.extend_from_slice(tail);
        (name, text)
    };
    let ct = b"Content-Type: application/pkcs7-mime\n\n";
    let mut cases = vec![
        opaque("f2: the value on a folded line", b"MIME-Version: 1.0\nContent-Type:\n application/pkcs7-mime; name=\"smime.p7m\"\n\n", b"\n"),
        opaque("f3: a folded line after the value", b"MIME-Version: 1.0\nContent-Type: application/pkcs7-mime\n x\n\n", b"\n"),
        opaque("f9: garbage after the base64", ct, b"\n=garbage\n"),
        opaque("parameters on folded lines", b"Content-Type: application/pkcs7-mime;\n\tsmime-type=signed-data;\n\tname=\"smime.p7m\"\n\n", b"\n"),
        opaque("a value cut by a fold", b"Content-Type: application/pkcs7-\n mime\n\n", b"\n"),
        opaque("a parameter folded without a semicolon", b"Content-Type: application/pkcs7-mime\n x=y\n\n", b"\n"),
        opaque("a tab fold", b"Content-Type: application/pkcs7-mime\n\tx\n\n", b"\n"),
        opaque("text after the value", b"Content-Type: application/pkcs7-mime x\n\n", b"\n"),
        opaque("a quoted value", b"Content-Type: \"application/pkcs7-mime\"; name=x\n\n", b"\n"),
        opaque("a comment", b"Content-Type: application/pkcs7-mime (comment); name=smime.p7m\n\n", b"\n"),
        opaque("an empty value", b"Content-Type: \n\n", b"\n"),
        opaque("an empty value before a semicolon", b"Content-Type: ;application/pkcs7-mime\n\n", b"\n"),
        opaque("an empty first Content-Type", b"Content-Type: \nContent-Type: application/pkcs7-mime\n\n", b"\n"),
        opaque("text/plain first", b"Content-Type: text/plain\nContent-Type: application/pkcs7-mime\n\n", b"\n"),
        opaque("a line of white space ends no headers", b"Content-Type: application/pkcs7-mime\n \n", b"\n"),
        opaque("a line of a tab ends no headers", b"Content-Type: application/pkcs7-mime\n\t\n", b"\n"),
        opaque("a CR line ends them", b"Content-Type: application/pkcs7-mime\n\r\n", b"\n"),
        opaque("a folded line of white space, then the end", b"X: y\n \nContent-Type: application/pkcs7-mime\n\n", b"\n"),
        opaque("a line without a colon", b"Content-Type: application/pkcs7-mime\nno colon here\n\n", b"\n"),
        opaque("a name without a colon, folded", b"Content-Type\n application/pkcs7-mime\n\n", b"\n"),
        opaque("white space before the first header", b" Content-Type: application/pkcs7-mime\n\n", b"\n"),
        opaque("a soft end", ct, b"\n-trailer\n"),
        opaque("padding alone", ct, b"\n==\n"),
        opaque("an odd group", ct, b"\nZZ\n"),
        opaque("a vertical tab", ct, b"\x0b\n"),
        opaque("a dot", ct, b"\n.\n"),
        opaque("padding inside a group", ct, b"\nab=c\n"),
        opaque("blank lines in the base64", ct, b"\n\n\n"),
    ];
    let mut text = b"Content-Type: application/pkcs7-mime\n\n".to_vec();
    text.extend_from_slice(&body[..66]);
    text.push(b'-');
    text.extend_from_slice(&body[66..]);
    cases.push(("a dash inside a group", text));
    let signature = base64_lines(&detached);
    let multipart = |name: &'static str, kind: &[u8]| {
        let mut text = b"MIME-Version: 1.0\n".to_vec();
        text.extend_from_slice(kind);
        text.extend_from_slice(b"\n\nThis is an S/MIME signed message\n\n------B\nA message signed for the CMS fixtures.\n\n------B\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\nContent-Transfer-Encoding: base64\n\n");
        text.extend_from_slice(&signature);
        text.extend_from_slice(b"\n------B--\n\n");
        (name, text)
    };
    cases.extend([
        multipart("a boundary", b"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=\"----B\""),
        multipart("a boundary on a folded line", b"Content-Type: multipart/signed;\n boundary=\"----B\""),
        multipart("a boundary folded without a semicolon", b"Content-Type: multipart/signed\n boundary=\"----B\""),
        multipart("a semicolon starting a fold", b"Content-Type: multipart/signed\n ; boundary=\"----B\""),
        multipart("a semicolon before a name", b"Content-Type: multipart/signed; ;boundary=\"----B\""),
        multipart("an unquoted boundary", b"Content-Type: multipart/signed; boundary=----B"),
        multipart("spaces around the equals sign", b"Content-Type: multipart/signed; BOUNDARY = \"----B\""),
        multipart("the first of two boundaries", b"Content-Type: multipart/signed; boundary=\"zzz\"\n boundary=\"----B\""),
        multipart("a name cut by a fold", b"Content-Type: multipart/signed; boundary\n =\"----B\""),
        multipart("a quote left open", b"Content-Type: multipart/signed; boundary=\"----B\n \""),
        multipart("a semicolon in a quoted parameter", b"Content-Type: multipart/signed; x=\"a;b\"; boundary=\"----B\""),
    ]);
    cases
}

/// Every case of [`mime_cases`] read by `oxi-ssl cms -verify` and by each
/// oracle: the exit codes must agree.
#[test]
fn mime_messages_read_as_the_oracles_read_them() {
    let binary = oxi_ssl();
    let dir = cms_dir("4.1.1");
    let work = scratch("mime");
    fs::write(work.join("no.cnf"), b"").expect("no.cnf");
    let oracles = oracles();
    let mut differ = Vec::new();
    for (index, (name, text)) in mime_cases(&dir).into_iter().enumerate() {
        let file = work.join(format!("case-{index}.eml"));
        fs::write(&file, &text).expect("case");
        let args = [
            OsStr::new("cms"),
            OsStr::new("-verify"),
            OsStr::new("-noverify"),
            OsStr::new("-nosigs"),
            OsStr::new("-in"),
            file.as_os_str(),
            OsStr::new("-out"),
            OsStr::new("-"),
        ];
        let ours = run(binary, &args, &work, b"").status;
        for oracle in &oracles {
            let theirs = run(&oracle.path, &args, &work, b"").status;
            if theirs != ours {
                differ.push(format!(
                    "{name}: {} {theirs:?}, oxi-ssl {ours:?}",
                    oracle.version
                ));
            }
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// Certificate files with a block that does not decode: `crl2pkcs7`
/// refuses them and `cms -verify` and `-sign` skip the block, each as both
/// oracles do; `crl2pkcs7` writes what they write where it reads the file.
#[test]
fn certificate_files_with_a_bad_block_load_as_the_oracles_load_them() {
    let binary = oxi_ssl();
    let dir = cms_dir("4.1.1");
    let work = scratch("bad-blocks");
    fs::write(work.join("no.cnf"), b"").expect("no.cnf");
    let good = fs::read(under(&dir, "certs/RSA.pem")).expect("RSA.pem");
    let other = fs::read(under(&dir, "certs/other.pem")).expect("other.pem");
    let bad = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let files: [(&str, Vec<u8>); 7] = [
        ("good", good.clone()),
        ("good-bad", [&good[..], bad].concat()),
        ("bad-good", [&bad[..], &good].concat()),
        ("other-bad-good", [&other[..], bad, &good].concat()),
        (
            "unended",
            [&good[..], b"-----BEGIN CERTIFICATE-----\nAAAA\n"].concat(),
        ),
        ("bad", bad.to_vec()),
        ("text", b"no certificate here\n".to_vec()),
    ];
    let message = under(&dir, "sign/RSA/nocerts.der");
    let content = under(&dir, "inputs/msg.txt");
    let key = under(&dir, "keys/RSA.pem");
    let signer = under(&dir, "certs/RSA.pem");
    let oracles = oracles();
    let mut differ = Vec::new();
    for (name, bytes) in &files {
        let file = work.join(format!("{name}.pem"));
        fs::write(&file, bytes).expect("certificate file");
        let runs: [Vec<&OsStr>; 3] = [
            vec![
                "crl2pkcs7".as_ref(),
                "-nocrl".as_ref(),
                "-outform".as_ref(),
                "DER".as_ref(),
                "-certfile".as_ref(),
                file.as_os_str(),
            ],
            vec![
                "cms".as_ref(),
                "-verify".as_ref(),
                "-noverify".as_ref(),
                "-inform".as_ref(),
                "DER".as_ref(),
                "-in".as_ref(),
                message.as_os_str(),
                "-certfile".as_ref(),
                file.as_os_str(),
            ],
            vec![
                "cms".as_ref(),
                "-sign".as_ref(),
                "-in".as_ref(),
                content.as_os_str(),
                "-signer".as_ref(),
                signer.as_os_str(),
                "-inkey".as_ref(),
                key.as_os_str(),
                "-certfile".as_ref(),
                file.as_os_str(),
            ],
        ];
        for args in &runs {
            let ours = run(binary, args, &work, b"");
            for oracle in &oracles {
                let theirs = run(&oracle.path, args, &work, b"");
                let what = format!("{name}: {:?} {}", args[0], oracle.version);
                if theirs.status != ours.status {
                    differ.push(format!(
                        "{what}: oracle {:?}, oxi-ssl {:?} {}",
                        theirs.status, ours.status, ours.stderr
                    ));
                } else if args[0] == "crl2pkcs7" && ours.stdout != theirs.stdout {
                    differ.push(format!("{what}: another message"));
                }
            }
            if args[0] == "crl2pkcs7" && matches!(*name, "good-bad" | "bad-good" | "unended") {
                assert_eq!(ours.status, Some(1), "{name}");
                assert!(ours.stderr.contains("error loading certificates"), "{name}");
            }
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// `-keyid` with a signer certificate that has no subject key identifier:
/// exit 3, and 4.1.1's first line, which names the key file.
#[test]
fn a_keyid_signer_without_a_key_identifier_is_named_as_the_oracle_names_it() {
    let binary = oxi_ssl();
    let work = scratch("keyid");
    fs::write(work.join("no.cnf"), b"").expect("no.cnf");
    let made = |args: &[&str]| {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let ran = run(binary, &args, &work, b"");
        assert_eq!(ran.status, Some(0), "{args:?}: {}", ran.stderr);
    };
    made(&["genpkey", "-algorithm", "ED25519", "-out", "key.pem"]);
    made(&[
        "req",
        "-x509",
        "-new",
        "-key",
        "key.pem",
        "-subj",
        "/CN=no key id",
        "-days",
        "30",
        "-addext",
        "subjectKeyIdentifier=none",
        "-addext",
        "authorityKeyIdentifier=none",
        "-out",
        "cert.pem",
    ]);
    fs::write(work.join("msg.txt"), b"hello\n").expect("msg.txt");
    let args: Vec<&OsStr> = [
        "cms", "-sign", "-keyid", "-in", "msg.txt", "-signer", "cert.pem", "-inkey", "key.pem",
    ]
    .into_iter()
    .map(OsStr::new)
    .collect();
    let ours = run(binary, &args, &work, b"");
    assert_eq!(ours.status, Some(3), "{}", ours.stderr);
    assert_eq!(
        ours.stderr.lines().next(),
        Some("Error adding SignerInfo with key from key.pem")
    );
    assert_eq!(reasons(&ours.stderr), ["certificate has no keyid"]);
    for oracle in oracles() {
        let theirs = run(&oracle.path, &args, &work, b"");
        assert_eq!(
            theirs.status,
            Some(3),
            "{}: {}",
            oracle.version,
            theirs.stderr
        );
        assert!(reasons(&theirs.stderr).ends_with(&["certificate has no keyid".to_string()]));
        if oracle.at_least(4, 0) {
            assert_eq!(theirs.stderr.lines().next(), ours.stderr.lines().next());
        }
    }
}

/// The SHA-256 of the content every fixture message holds.
const CONTENT_SHA256: &str = "7a6c13188ec69161494d0b1c7ed4537b5184b4e112f3d8c29ad3e5fe5559bac9";

/// Every decrypt run of both oracles' fixture lists, through `oxi-ssl cms
/// -decrypt` and `smime -decrypt`.
#[test]
fn decryptions_replay_through_the_command() {
    let binary = oxi_ssl();
    for version in VERSIONS {
        let dir = cms_dir(version);
        let work = scratch(&format!("decrypt-{version}"));
        fs::write(work.join("no.cnf"), b"").expect("no.cnf");
        let text = fs::read_to_string(dir.join("decrypt.tsv")).expect("decrypt.tsv");
        let tally = Tally::default();
        let failures = std::sync::Mutex::new(Vec::new());
        let lines: Vec<&str> = text.lines().collect();
        std::thread::scope(|scope| {
            for (index, part) in lines.chunks(lines.len().div_ceil(4).max(1)).enumerate() {
                let (dir, work, tally, failures) = (&dir, &work, &tally, &failures);
                scope.spawn(move || {
                    let out = work.join(format!("decrypted-{index}"));
                    for line in part {
                        let fields: Vec<&str> = line.split('\t').collect();
                        let (name, command, words, verdict) =
                            (fields[0], fields[1], fields[2], fields[3]);
                        let form = if name.ends_with(".pem") { "PEM" } else { "DER" };
                        let _ = fs::remove_file(&out);
                        let mut args: Vec<std::ffi::OsString> = vec![
                            command.into(),
                            "-decrypt".into(),
                            "-binary".into(),
                            "-inform".into(),
                            form.into(),
                            "-in".into(),
                            under(dir, name).into_os_string(),
                            "-out".into(),
                            out.clone().into_os_string(),
                        ];
                        args.extend(arguments(dir, words));
                        let args: Vec<&OsStr> = args.iter().map(|arg| arg.as_os_str()).collect();
                        let ran = run(binary, &args, work, b"");
                        tally.runs.fetch_add(1, Ordering::Relaxed);
                        let agrees = if verdict == "OK" {
                            let written = fs::read(&out).unwrap_or_default();
                            let digest: String = Sha256::digest(&written)
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect();
                            // Garbage: the oracle's random content key passed the
                            // padding check, one time in 256. oxi-ssl's random key
                            // fails it, or passes it too and writes other garbage,
                            // but never the content.
                            let garbage = fields.get(4) != Some(&CONTENT_SHA256)
                                && (ran.stderr.contains("Error decrypting CMS structure")
                                    || ran.status == Some(0) && digest != CONTENT_SHA256);
                            ran.status == Some(0) && fields.get(4) == Some(&digest.as_str())
                                || garbage
                        } else {
                            let last = fields.get(5).copied().unwrap_or_default();
                            let ours = ran
                                .stderr
                                .lines()
                                .rfind(|line| !line.contains(":error:"))
                                .unwrap_or_default();
                            // The countermeasure decrypts a wrong RSA key to a random
                            // content key, which one time in 256 passes the padding
                            // check, so a recorded failure may be garbage here.
                            ran.status == Some(4) && ours == last
                                || (ran.status == Some(0)
                                    && last == "Error decrypting CMS structure")
                        };
                        if agrees {
                            tally.agree.fetch_add(1, Ordering::Relaxed);
                        } else if differs_by_rule(name, words) {
                            tally.by_rule.fetch_add(1, Ordering::Relaxed);
                        } else if version == "4.1.1" {
                            failures.lock().expect("lock").push(format!(
                                "{name} {command} {words}: oracle {verdict} {:?}, oxi-ssl {:?} {}",
                                fields.get(4..),
                                ran.status,
                                ran.stderr
                            ));
                        }
                    }
                });
            }
        });
        eprintln!(
            "{}",
            tally.line(&format!("cms/smime -decrypt, {version} runs"))
        );
        let failures = failures.into_inner().expect("lock");
        assert!(
            failures.is_empty(),
            "{} runs differ:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}

/// A signer family: its certificate and key name in the fixtures, and the
/// options it signs with.
struct Family {
    name: &'static str,
    file: &'static str,
    options: &'static [&'static str],
    /// Whether the oracle signs it with attributes in `cms -sign`.
    attributes: bool,
}

const FAMILIES: &[Family] = &[
    Family {
        name: "RSA",
        file: "RSA",
        options: &[],
        attributes: true,
    },
    Family {
        name: "RSA-PSS-padding",
        file: "RSA",
        options: &["-keyopt", "rsa_padding_mode:pss"],
        attributes: true,
    },
    Family {
        name: "RSA-PSS",
        file: "RSA-PSS",
        options: &[],
        attributes: true,
    },
    Family {
        name: "P-256",
        file: "P-256",
        options: &[],
        attributes: true,
    },
    Family {
        name: "P-384",
        file: "P-384",
        options: &[],
        attributes: true,
    },
    Family {
        name: "P-521",
        file: "P-521",
        options: &[],
        attributes: true,
    },
    Family {
        name: "ED25519",
        file: "ED25519",
        options: &[],
        attributes: true,
    },
    Family {
        name: "ED448",
        file: "ED448",
        options: &["-noattr"],
        attributes: false,
    },
    Family {
        name: "ML-DSA-44",
        file: "ML-DSA-44",
        options: &[],
        attributes: true,
    },
    Family {
        name: "ML-DSA-65",
        file: "ML-DSA-65",
        options: &[],
        attributes: true,
    },
    Family {
        name: "ML-DSA-87",
        file: "ML-DSA-87",
        options: &[],
        attributes: true,
    },
    Family {
        name: "SLH-DSA-SHA2-128f",
        file: "SLH-DSA-SHA2-128f",
        options: &[],
        attributes: true,
    },
    Family {
        name: "SLH-DSA-SHAKE-128f",
        file: "SLH-DSA-SHAKE-128f",
        options: &[],
        attributes: true,
    },
    Family {
        name: "SLH-DSA-SHA2-192f",
        file: "SLH-DSA-SHA2-192f",
        options: &[],
        attributes: true,
    },
    Family {
        name: "SLH-DSA-SHAKE-256f",
        file: "SLH-DSA-SHAKE-256f",
        options: &[],
        attributes: true,
    },
];

/// How a signed message is written and how it is read back.
struct Form {
    name: &'static str,
    sign: &'static [&'static str],
    /// The options that read it back, and whether `-content` must come too.
    read: &'static [&'static str],
    detached: bool,
}

const SIGN_FORMS: &[Form] = &[
    Form {
        name: "smime",
        sign: &[],
        read: &[],
        detached: false,
    },
    Form {
        name: "smime-opaque",
        sign: &["-nodetach"],
        read: &[],
        detached: false,
    },
    Form {
        name: "der",
        sign: &["-outform", "DER", "-nodetach"],
        read: &["-inform", "DER"],
        detached: false,
    },
    Form {
        name: "der-detached",
        sign: &["-outform", "DER"],
        read: &["-inform", "DER"],
        detached: true,
    },
    Form {
        name: "pem",
        sign: &["-outform", "PEM", "-nodetach"],
        read: &["-inform", "PEM"],
        detached: false,
    },
    Form {
        name: "der-stream",
        sign: &["-outform", "DER", "-stream"],
        read: &["-inform", "DER"],
        detached: false,
    },
];

/// The words of a run, as arguments.
fn words<'a>(parts: &[&'a [&'a str]]) -> Vec<&'a OsStr> {
    parts
        .iter()
        .flat_map(|part| part.iter().map(OsStr::new))
        .collect()
}

/// One side of a round trip: who made it and who read it.
struct Trip<'a> {
    maker: &'a Path,
    reader: &'a Path,
    label: String,
}

/// Signs `content.txt` with `maker` and verifies with `reader`, returning
/// whether the reader passed it, or `None` when the maker refused.
fn sign_and_verify(
    trip: &Trip<'_>,
    family: &Family,
    form: &Form,
    command: &str,
    dir: &Path,
) -> Option<bool> {
    let cert = format!("certs/{}.pem", family.file);
    let key = format!("keys/{}.pem", family.file);
    let out = format!("{}.{}.{}", trip.label, family.name, form.name);
    let head = [
        command,
        "-sign",
        "-in",
        "content.txt",
        "-signer",
        &cert,
        "-inkey",
        &key,
        "-out",
        &out,
        "-certfile",
        "certs/int.pem",
    ];
    let mut sign = words(&[&head, family.options, form.sign]);
    if command == "smime" {
        sign.retain(|arg| *arg != OsStr::new("-noattr"));
    }
    let made = run(trip.maker, &sign, dir, b"");
    if made.status != Some(0) || !dir.join(&out).is_file() {
        return None;
    }
    let head = [
        command,
        "-verify",
        "-in",
        &out,
        "-CAfile",
        "certs/ca.pem",
        "-out",
        "verified.txt",
    ];
    let mut verify = words(&[&head, form.read]);
    if form.detached {
        verify.extend(words(&[&["-content", "content.txt"]]));
    }
    let read = run(trip.reader, &verify, dir, b"");
    let content = fs::read(dir.join("verified.txt")).unwrap_or_default();
    let expected = fs::read(dir.join("content.txt")).unwrap_or_default();
    Some(read.status == Some(0) && (content == expected || form.detached))
}

/// A recipient kind: the arguments that encrypt to it and the ones that
/// decrypt, and whether 3.5.10 has it.
struct RecipientKind {
    name: &'static str,
    encrypt: &'static [&'static str],
    decrypt: &'static [&'static str],
    old_oracle: bool,
}

const RECIPIENTS: &[RecipientKind] = &[
    RecipientKind {
        name: "ktri",
        encrypt: &["-recip", "certs/RSA.pem"],
        decrypt: &["-inkey", "keys/RSA.pem"],
        old_oracle: true,
    },
    RecipientKind {
        name: "oaep",
        encrypt: &[
            "-recip",
            "certs/RSA.pem",
            "-keyopt",
            "rsa_padding_mode:oaep",
            "-keyopt",
            "rsa_oaep_md:sha256",
        ],
        decrypt: &["-recip", "certs/RSA.pem", "-inkey", "keys/RSA.pem"],
        old_oracle: true,
    },
    RecipientKind {
        name: "ktri-keyid",
        encrypt: &["-recip", "certs/RSA.pem", "-keyid"],
        decrypt: &["-inkey", "keys/RSA.pem"],
        old_oracle: true,
    },
    RecipientKind {
        name: "kari-p256",
        encrypt: &["-recip", "certs/ecdh.pem"],
        decrypt: &["-inkey", "keys/ecdh.pem"],
        old_oracle: true,
    },
    RecipientKind {
        name: "kari-p384-sha384",
        encrypt: &["-recip", "certs/p384.pem", "-keyopt", "ecdh_kdf_md:sha384"],
        decrypt: &["-inkey", "keys/p384.pem"],
        old_oracle: true,
    },
    RecipientKind {
        name: "kari-p521",
        encrypt: &["-recip", "certs/p521.pem", "-aes128-wrap"],
        decrypt: &["-inkey", "keys/p521.pem"],
        old_oracle: true,
    },
    RecipientKind {
        name: "kem-768",
        encrypt: &["-recip", "certs/kem.pem"],
        decrypt: &["-inkey", "keys/kem.pem"],
        old_oracle: false,
    },
    RecipientKind {
        name: "kem-512",
        encrypt: &["-recip", "certs/kem512.pem"],
        decrypt: &["-inkey", "keys/kem512.pem"],
        old_oracle: false,
    },
    RecipientKind {
        name: "kem-1024-sha512-ukm",
        encrypt: &[
            "-recip",
            "certs/kem1024.pem",
            "-recip_kdf",
            "HKDF-SHA512",
            "-recip_ukm",
            "0102",
        ],
        decrypt: &["-inkey", "keys/kem1024.pem"],
        old_oracle: false,
    },
    RecipientKind {
        name: "kek",
        encrypt: &[
            "-secretkey",
            "000102030405060708090a0b0c0d0e0f",
            "-secretkeyid",
            "0102",
        ],
        decrypt: &[
            "-secretkey",
            "000102030405060708090a0b0c0d0e0f",
            "-secretkeyid",
            "0102",
        ],
        old_oracle: true,
    },
    RecipientKind {
        name: "pwri",
        encrypt: &["-pwri_password", "fixture"],
        decrypt: &["-pwri_password", "fixture"],
        old_oracle: true,
    },
];

const CIPHERS: &[&str] = &["-aes-128-cbc", "-aes-256-gcm", "-des3", "-aes-192-cbc"];

const ENCRYPT_FORMS: &[Form] = &[
    Form {
        name: "smime",
        sign: &[],
        read: &[],
        detached: false,
    },
    Form {
        name: "der",
        sign: &["-outform", "DER"],
        read: &["-inform", "DER"],
        detached: false,
    },
    Form {
        name: "pem",
        sign: &["-outform", "PEM"],
        read: &["-inform", "PEM"],
        detached: false,
    },
    Form {
        name: "stream",
        sign: &["-outform", "DER", "-stream"],
        read: &["-inform", "DER"],
        detached: false,
    },
];

/// Encrypts `content.txt` with `maker` and decrypts with `reader`: whether
/// the reader got the content back, or `None` when the maker refused.
fn encrypt_and_decrypt(
    trip: &Trip<'_>,
    kind: &RecipientKind,
    cipher: &str,
    form: &Form,
    command: &str,
    dir: &Path,
) -> Option<bool> {
    let out = format!("{}.{}{}.{}", trip.label, kind.name, cipher, form.name);
    let head = [
        command,
        "-encrypt",
        "-in",
        "content.txt",
        "-out",
        &out,
        cipher,
    ];
    let encrypt = words(&[&head, kind.encrypt, form.sign]);
    let made = run(trip.maker, &encrypt, dir, b"");
    if made.status != Some(0) || !dir.join(&out).is_file() {
        return None;
    }
    let decrypted = format!("{out}.out");
    let head = [command, "-decrypt", "-in", &out, "-out", &decrypted];
    let decrypt = words(&[&head, kind.decrypt, form.read]);
    let read = run(trip.reader, &decrypt, dir, b"");
    let content = fs::read(dir.join(&decrypted)).unwrap_or_default();
    let expected = mime_canonical(&fs::read(dir.join("content.txt")).unwrap_or_default());
    Some(read.status == Some(0) && content == expected)
}

/// Text with every line ending in CRLF, as the commands encrypt it.
fn mime_canonical(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in text.split_inclusive(|&byte| byte == b'\n') {
        match line.strip_suffix(b"\n") {
            Some(body) => {
                out.extend_from_slice(body.strip_suffix(b"\r").unwrap_or(body));
                out.extend_from_slice(b"\r\n");
            }
            None => out.extend_from_slice(line),
        }
    }
    out
}

/// The fixtures copied into a scratch folder, with a content to sign.
fn fixture_folder(name: &str) -> PathBuf {
    let dir = scratch(name);
    let source = cms_dir("4.1.1");
    for sub in ["certs", "keys"] {
        fs::create_dir_all(dir.join(sub)).expect("mkdir");
        for entry in fs::read_dir(source.join(sub)).expect("read_dir").flatten() {
            fs::copy(entry.path(), dir.join(sub).join(entry.file_name())).expect("copy");
        }
    }
    fs::write(dir.join("no.cnf"), b"").expect("no.cnf");
    fs::write(
        dir.join("content.txt"),
        b"Content-Type: text/plain\r\n\r\nA round trip\r\nof two lines.\r\n",
    )
    .expect("content");
    dir
}

/// One row of the round-trip table.
#[derive(Default)]
struct Row {
    runs: usize,
    passed: usize,
    refused_by_maker: usize,
    failed: Vec<String>,
}

fn record(row: &mut Row, label: String, outcome: Option<bool>, limit: bool) {
    row.runs += 1;
    match outcome {
        Some(true) => row.passed += 1,
        None => row.refused_by_maker += 1,
        Some(false) if limit => row.refused_by_maker += 1,
        Some(false) => row.failed.push(label),
    }
}

/// Whether `oracle` is known not to sign or read this family: 3.5.10 has
/// no default digest for EdDSA, ML-DSA and SLH-DSA, and an RSA-PSS key's
/// own message fails on both; Ed448 in 4.1.1 signs without attributes
/// only.
fn signing_limit(oracle: &Oracle, family: &Family) -> bool {
    let modern = matches!(family.file, "ED25519" | "ED448")
        || family.file.starts_with("ML-")
        || family.file.starts_with("SLH-");
    family.file == "RSA-PSS" || (!oracle.at_least(4, 0) && modern) || !family.attributes
}

/// Signed messages of every family and form, made by one side and read by
/// the other, for each oracle.
#[test]
fn signed_messages_round_trip_through_both_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP cli_cms signing round trips: no oracle");
        return;
    }
    let binary = oxi_ssl();
    for oracle in &oracles {
        let dir = fixture_folder(&format!("sign-{}", oracle.release.0));
        let mut ours = Row::default();
        let mut theirs = Row::default();
        for family in FAMILIES {
            for form in SIGN_FORMS {
                let to_oracle = Trip {
                    maker: binary,
                    reader: &oracle.path,
                    label: "oxi".into(),
                };
                let outcome = sign_and_verify(&to_oracle, family, form, "cms", &dir);
                let limit = signing_limit(oracle, family) && outcome == Some(false);
                record(
                    &mut ours,
                    format!("oxi-ssl signs {} {}", family.name, form.name),
                    outcome,
                    limit,
                );
                let from_oracle = Trip {
                    maker: &oracle.path,
                    reader: binary,
                    label: "oracle".into(),
                };
                let outcome = sign_and_verify(&from_oracle, family, form, "cms", &dir);
                // An RSA-PSS key's message is labeled rsaEncryption by both
                // oracles, which refuse it themselves; so does oxi-ssl.
                let broken = family.file == "RSA-PSS" && outcome == Some(false);
                record(
                    &mut theirs,
                    format!("oracle signs {} {}", family.name, form.name),
                    outcome,
                    broken,
                );
            }
        }
        for family in FAMILIES
            .iter()
            .filter(|family| matches!(family.file, "RSA" | "P-256" | "P-384"))
        {
            if !family.options.is_empty() {
                continue;
            }
            for form in SIGN_FORMS.iter().filter(|form| form.name != "der-stream") {
                let to_oracle = Trip {
                    maker: binary,
                    reader: &oracle.path,
                    label: "oxi-smime".into(),
                };
                record(
                    &mut ours,
                    format!("oxi-ssl smime signs {} {}", family.name, form.name),
                    sign_and_verify(&to_oracle, family, form, "smime", &dir),
                    false,
                );
                let from_oracle = Trip {
                    maker: &oracle.path,
                    reader: binary,
                    label: "oracle-smime".into(),
                };
                record(
                    &mut theirs,
                    format!("oracle smime signs {} {}", family.name, form.name),
                    sign_and_verify(&from_oracle, family, form, "smime", &dir),
                    false,
                );
            }
        }
        eprintln!(
            "{}: oxi-ssl signs, oracle verifies: {} runs, {} pass, {} oracle limits",
            oracle.version, ours.runs, ours.passed, ours.refused_by_maker
        );
        eprintln!(
            "{}: oracle signs, oxi-ssl verifies: {} runs, {} pass, {} the oracle refuses to sign",
            oracle.version, theirs.runs, theirs.passed, theirs.refused_by_maker
        );
        assert!(
            ours.failed.is_empty(),
            "{}: {:?}",
            oracle.version,
            ours.failed
        );
        assert!(
            theirs.failed.is_empty(),
            "{}: {:?}",
            oracle.version,
            theirs.failed
        );
        assert!(
            ours.passed > 0 && theirs.passed > 0,
            "{}: nothing passed",
            oracle.version
        );
    }
}

/// Encrypted messages to every recipient kind, under four ciphers and in
/// every form, made by one side and read by the other, for each oracle.
#[test]
fn encrypted_messages_round_trip_through_both_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP cli_cms encryption round trips: no oracle");
        return;
    }
    let binary = oxi_ssl();
    for oracle in &oracles {
        let dir = fixture_folder(&format!("encrypt-{}", oracle.release.0));
        let mut ours = Row::default();
        let mut theirs = Row::default();
        for kind in RECIPIENTS {
            let limit = !kind.old_oracle && !oracle.at_least(3, 6);
            for cipher in CIPHERS {
                for form in ENCRYPT_FORMS {
                    let to_oracle = Trip {
                        maker: binary,
                        reader: &oracle.path,
                        label: "oxi".into(),
                    };
                    record(
                        &mut ours,
                        format!("oxi-ssl encrypts {} {cipher} {}", kind.name, form.name),
                        encrypt_and_decrypt(&to_oracle, kind, cipher, form, "cms", &dir),
                        limit,
                    );
                    let from_oracle = Trip {
                        maker: &oracle.path,
                        reader: binary,
                        label: "oracle".into(),
                    };
                    record(
                        &mut theirs,
                        format!("oracle encrypts {} {cipher} {}", kind.name, form.name),
                        encrypt_and_decrypt(&from_oracle, kind, cipher, form, "cms", &dir),
                        limit,
                    );
                }
            }
        }
        for cipher in ["-aes-128-cbc", "-des3", "-aes256"] {
            for form in ENCRYPT_FORMS.iter().filter(|form| form.name != "stream") {
                let kind = &RECIPIENTS[0];
                let to_oracle = Trip {
                    maker: binary,
                    reader: &oracle.path,
                    label: "oxi-smime".into(),
                };
                record(
                    &mut ours,
                    format!("oxi-ssl smime encrypts {cipher} {}", form.name),
                    encrypt_and_decrypt(&to_oracle, kind, cipher, form, "smime", &dir),
                    false,
                );
                let from_oracle = Trip {
                    maker: &oracle.path,
                    reader: binary,
                    label: "oracle-smime".into(),
                };
                record(
                    &mut theirs,
                    format!("oracle smime encrypts {cipher} {}", form.name),
                    encrypt_and_decrypt(&from_oracle, kind, cipher, form, "smime", &dir),
                    false,
                );
            }
        }
        eprintln!(
            "{}: oxi-ssl encrypts, oracle decrypts: {} runs, {} pass, {} oracle limits",
            oracle.version, ours.runs, ours.passed, ours.refused_by_maker
        );
        eprintln!(
            "{}: oracle encrypts, oxi-ssl decrypts: {} runs, {} pass, {} the oracle refuses",
            oracle.version, theirs.runs, theirs.passed, theirs.refused_by_maker
        );
        assert!(
            ours.failed.is_empty(),
            "{}: {:?}",
            oracle.version,
            ours.failed
        );
        assert!(
            theirs.failed.is_empty(),
            "{}: {:?}",
            oracle.version,
            theirs.failed
        );
    }
}

/// EncryptedData, data and DigestedData, made by one side and read by the
/// other.
#[test]
fn other_content_types_round_trip_through_both_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP cli_cms other content types: no oracle");
        return;
    }
    let binary = oxi_ssl();
    const KEYS: &[(&str, &str)] = &[
        ("-aes-128-cbc", "000102030405060708090a0b0c0d0e0f"),
        (
            "-aes-192-cbc",
            "000102030405060708090a0b0c0d0e0f0001020304050607",
        ),
        (
            "-aes-256-cbc",
            "000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f",
        ),
        ("-des3", "000102030405060708090a0b0c0d0e0f0001020304050607"),
        ("-camellia-128-cbc", "000102030405060708090a0b0c0d0e0f"),
    ];
    for oracle in &oracles {
        let dir = fixture_folder(&format!("other-{}", oracle.release.0));
        let expected = mime_canonical(&fs::read(dir.join("content.txt")).expect("content"));
        let mut failed = Vec::new();
        let mut runs = 0;
        for (maker, reader, label) in [
            (binary, oracle.path.as_path(), "oxi"),
            (oracle.path.as_path(), binary, "oracle"),
        ] {
            for (cipher, key) in KEYS {
                let out = format!("{label}{cipher}.der");
                let made = run(
                    maker,
                    &words(&[&[
                        "cms",
                        "-EncryptedData_encrypt",
                        "-in",
                        "content.txt",
                        cipher,
                        "-secretkey",
                        key,
                        "-outform",
                        "DER",
                        "-out",
                        &out,
                    ]]),
                    &dir,
                    b"",
                );
                let read = run(
                    reader,
                    &words(&[&[
                        "cms",
                        "-EncryptedData_decrypt",
                        "-inform",
                        "DER",
                        "-in",
                        &out,
                        "-secretkey",
                        key,
                    ]]),
                    &dir,
                    b"",
                );
                runs += 1;
                if made.status != Some(0) || read.status != Some(0) || read.stdout != expected {
                    failed.push(format!("{label} EncryptedData {cipher}"));
                }
            }
            for (operation, verify) in [
                ("-data_create", "-data_out"),
                ("-digest_create", "-digest_verify"),
            ] {
                for form in ["DER", "PEM", "SMIME"] {
                    let out = format!("{label}{operation}.{form}");
                    let made = run(
                        maker,
                        &words(&[&[
                            "cms",
                            operation,
                            "-in",
                            "content.txt",
                            "-outform",
                            form,
                            "-out",
                            &out,
                        ]]),
                        &dir,
                        b"",
                    );
                    let read = run(
                        reader,
                        &words(&[&["cms", verify, "-inform", form, "-in", &out]]),
                        &dir,
                        b"",
                    );
                    runs += 1;
                    if made.status != Some(0) || read.status != Some(0) || read.stdout != expected {
                        failed.push(format!("{label} {operation} {form}"));
                    }
                }
            }
        }
        eprintln!(
            "{}: other content types: {runs} runs, {} pass",
            oracle.version,
            runs - failed.len()
        );
        assert!(failed.is_empty(), "{}: {failed:?}", oracle.version);
    }
}

/// The segment lengths of the first constructed OCTET STRING, or `[0]`,
/// of indefinite length in a BER message.
fn segments(ber: &[u8]) -> Vec<usize> {
    let mut lengths = Vec::new();
    let mut at = 0;
    let mut inside = false;
    while at + 2 <= ber.len() {
        let tag = ber[at];
        let first = ber[at + 1];
        if first == 0x80 {
            inside = tag == 0x24 || (tag == 0xa0 && ber.get(at + 2) == Some(&0x04));
            at += 2;
            continue;
        }
        let (head, length) = if first < 0x80 {
            (2, usize::from(first))
        } else {
            let count = usize::from(first & 0x7f);
            let mut length = 0usize;
            for index in 0..count {
                length = length << 8 | usize::from(ber.get(at + 2 + index).copied().unwrap_or(0));
            }
            (2 + count, length)
        };
        if tag == 0x04 && inside {
            lengths.push(length);
            at += head + length;
            continue;
        }
        if tag == 0 && first == 0 && inside {
            return lengths;
        }
        if tag & 0x20 != 0 {
            at += head;
        } else {
            at += head + length;
        }
    }
    lengths
}

/// `-stream` encryption cuts the ciphertext as 4.1.1 does, for a block
/// cipher and an authenticated one, over content of many segments.
#[test]
fn streamed_ciphertext_is_cut_as_the_oracle_cuts_it() {
    let Some(oracle) = oracles().into_iter().find(|oracle| oracle.at_least(4, 1)) else {
        eprintln!("SKIP cli_cms stream segments: no 4.1 oracle");
        return;
    };
    let binary = oxi_ssl();
    let dir = fixture_folder("stream");
    let mut checked = 0;
    for size in [0usize, 15, 16, 4095, 4096, 4097, 9200, 12288] {
        let content: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
        fs::write(dir.join("big.bin"), &content).expect("big.bin");
        for cipher in ["-aes-128-cbc", "-des3", "-aes-256-gcm"] {
            let mut cuts = Vec::new();
            for program in [binary, oracle.path.as_path()] {
                let ran = run(
                    program,
                    &words(&[&[
                        "cms",
                        "-encrypt",
                        "-binary",
                        "-in",
                        "big.bin",
                        "-stream",
                        "-outform",
                        "DER",
                        cipher,
                        "-recip",
                        "certs/RSA.pem",
                    ]]),
                    &dir,
                    b"",
                );
                cuts.push((ran.status, segments(&ran.stdout)));
            }
            if cuts[1].0 == Some(0) {
                assert_eq!(cuts[0], cuts[1], "{size} bytes {cipher}");
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "the oracle streamed nothing");
}

/// X25519 and X448 key agreement (RFC 8418), and AES-CCM and
/// ChaCha20-Poly1305 content (RFC 5084, RFC 8103), which neither oracle
/// writes or reads: what `oxi-ssl` encrypts to them, it decrypts.
#[test]
fn recipients_the_oracles_lack_round_trip_through_oxi_ssl() {
    let binary = oxi_ssl();
    let dir = fixture_folder("oxi-only");
    let expected = mime_canonical(&fs::read(dir.join("content.txt")).expect("content"));
    let mut failed = Vec::new();
    let mut runs = 0;
    for name in ["x25519", "x448", "ecdh", "kem"] {
        let cert = format!("certs/{name}.pem");
        let key = format!("keys/{name}.pem");
        for cipher in [
            "-aes-128-cbc",
            "-aes-256-gcm",
            "-aes-128-ccm",
            "-chacha20-poly1305",
        ] {
            for form in ["SMIME", "DER"] {
                let out = format!("{name}{cipher}.{form}");
                let made = run(
                    binary,
                    &words(&[&[
                        "cms",
                        "-encrypt",
                        "-in",
                        "content.txt",
                        cipher,
                        "-recip",
                        &cert,
                        "-outform",
                        form,
                        "-out",
                        &out,
                    ]]),
                    &dir,
                    b"",
                );
                let read = run(
                    binary,
                    &words(&[&[
                        "cms", "-decrypt", "-inform", form, "-in", &out, "-inkey", &key,
                    ]]),
                    &dir,
                    b"",
                );
                runs += 1;
                if made.status != Some(0) || read.status != Some(0) || read.stdout != expected {
                    failed.push(format!(
                        "{name} {cipher} {form}: {} {}",
                        made.stderr, read.stderr
                    ));
                }
            }
        }
    }
    eprintln!("oxi-ssl alone: {runs} runs, {} pass", runs - failed.len());
    assert!(failed.is_empty(), "{failed:?}");
}

/// `-aes128-wrap`, `-aes192-wrap` and `-aes256-wrap` choose the key wrap of
/// a key agreement or KEM recipient: the oracle's print names the wrap
/// asked for and no other, and the oracle decrypts the message.
#[test]
fn key_wraps_are_the_ones_asked_for() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP cli_cms key wraps: no oracle");
        return;
    }
    let binary = oxi_ssl();
    let wraps = ["aes128", "aes192", "aes256"];
    for oracle in &oracles {
        let dir = fixture_folder(&format!("wrap-{}", oracle.release.0));
        let expected = mime_canonical(&fs::read(dir.join("content.txt")).expect("content"));
        let recipients: &[&str] = if oracle.at_least(3, 6) {
            &["ecdh", "kem"]
        } else {
            &["ecdh"]
        };
        let mut failed = Vec::new();
        for name in recipients {
            let cert = format!("certs/{name}.pem");
            let key = format!("keys/{name}.pem");
            for wrap in wraps {
                let flag = format!("-{wrap}-wrap");
                let out = format!("{name}-{wrap}.der");
                let made = run(
                    binary,
                    &words(&[&[
                        "cms",
                        "-encrypt",
                        "-in",
                        "content.txt",
                        &flag,
                        "-recip",
                        &cert,
                        "-outform",
                        "DER",
                        "-out",
                        &out,
                    ]]),
                    &dir,
                    b"",
                );
                let printed = run(
                    &oracle.path,
                    &words(&[&["cms", "-cmsout", "-print", "-inform", "DER", "-in", &out]]),
                    &dir,
                    b"",
                );
                let read = run(
                    &oracle.path,
                    &words(&[&[
                        "cms", "-decrypt", "-inform", "DER", "-in", &out, "-inkey", &key,
                    ]]),
                    &dir,
                    b"",
                );
                let text = String::from_utf8_lossy(&printed.stdout);
                let named: Vec<&str> = wraps
                    .into_iter()
                    .filter(|other| text.contains(&format!("id-{other}-wrap")))
                    .collect();
                if made.status != Some(0) || named != [wrap] || read.stdout != expected {
                    failed.push(format!("{name} {flag}: {named:?} {}", read.stderr));
                }
            }
        }
        eprintln!(
            "{}: key wraps: {} runs, {} pass",
            oracle.version,
            recipients.len() * wraps.len(),
            recipients.len() * wraps.len() - failed.len()
        );
        assert!(failed.is_empty(), "{}: {failed:?}", oracle.version);
    }
}
