//! Differential tests of the `cms` options whose output is random, run
//! between `oxi-ssl` and each oracle of `OXI_SSL_ORACLES` in both
//! directions, and of the malformed receipts and receipt requests the
//! oracles do not write.
//!
//! - Receipts (RFC 2634): one side signs a message that requests a
//!   receipt, either side signs the receipt, and each side verifies it
//!   against the message and prints the request.
//! - `-resign`: one side adds P-256 and P-384 signers to a message RSA
//!   signed, and the other verifies every signer.
//! - Content ciphers and recipients: one side encrypts with Camellia and
//!   ARIA in CBC and ECB mode, AES in ECB mode and two-key Triple-DES in
//!   ECB mode (`des-ede`), to key transport, key agreement, KEK and
//!   password recipients, and with cofactor ECDH on each curve, and the
//!   other decrypts; and the same with `smime` for ARIA, AES in ECB mode
//!   and `des-ede` to key transport. ARIA in CFB, OFB, CTR and GCM mode,
//!   AES in CFB and OFB mode and Camellia in CFB, OFB and CTR mode the same
//!   way, at each key size, and a GCM message whose tag fails, a KEK
//!   message under the wrong key and a password message under the wrong
//!   password, on both sides.
//! - RFC 3217's Triple-DES wrap over content of whole blocks: each side
//!   encrypts to every recipient kind with `cms`, and to key transport with
//!   `smime`, and the other decrypts; a wrong KEK, a wrong password and a
//!   changed byte fail with one error and no content.
//! - Refused ciphers: one of each way 4.1.1 refuses to encrypt content,
//!   through `cms` and `smime`, with `-stream` and `-out`: both fail alike
//!   and leave the same bytes.
//! - RSA-PSS settings: one side signs with each salt length and MGF1
//!   digest, and the other verifies.
//! - Malformed receipt requests and receipts, which oxi-ssl builds: both
//!   refuse them with the same exit code, lines and last reason, and
//!   neither panics.
//!
//! Each run has its own folder with the CMS fixtures' certificates and
//! keys. A test skips, saying so, with no oracle. The binary is built as
//! in cli_dgst.rs.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use oxi_ssl::cms::{
    Attribute, ContentInfo, Receipt, ReceiptRequest, ReceiptsFrom, SignedDataBuilder, Signer, oid,
};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::x509::{Certificate, GeneralName};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{ChildDeadline, CommandDeadline, Oracle, oracles};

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

fn cms_dir() -> PathBuf {
    vectors_dir().join("oracle").join("4.1.1").join("cms")
}

/// A folder of its own holding the CMS fixtures' certificates and keys, an
/// empty configuration, and a two-line content.
fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_cms_options")
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    for sub in ["certs", "keys"] {
        fs::create_dir_all(dir.join(sub)).expect("mkdir");
        for entry in fs::read_dir(cms_dir().join(sub))
            .expect("read_dir")
            .flatten()
        {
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

/// What a run did.
struct Ran {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

impl Ran {
    /// The lines of stderr that are not error-stack lines.
    fn lines(&self) -> Vec<&str> {
        self.stderr
            .lines()
            .filter(|line| !line.contains(":error:"))
            .collect()
    }

    /// The reason of the last error-stack line, as both print one.
    fn last_reason(&self) -> Option<String> {
        let line = self.stderr.lines().rev().find(|l| l.contains(":error:"))?;
        let fields: Vec<&str> = line.split(':').collect();
        fields.get(5).map(|reason| (*reason).to_string())
    }
}

/// Runs `program` in `dir` with `args`, each word that names a file under
/// `dir` by its `/`-separated path joined from its components.
fn run(program: &Path, dir: &Path, args: &[&str]) -> Ran {
    let args: Vec<std::ffi::OsString> = args
        .iter()
        .map(|arg| {
            let path = arg
                .split('/')
                .fold(dir.to_path_buf(), |path, part| path.join(part));
            if !arg.starts_with('-') && arg.contains('/') {
                path.into_os_string()
            } else {
                (*arg).into()
            }
        })
        .collect();
    let child = Command::new(program)
        .args(&args)
        .current_dir(dir)
        .env("OPENSSL_CONF", dir.join("no.cnf"))
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{}: {err}", program.display()));
    let out = child
        .wait_with_output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", program.display()));
    Ran {
        status: out.status.code(),
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// The two sides of a round trip: oxi-ssl, and one oracle.
fn sides(oracle: &Oracle) -> [(&'static str, PathBuf); 2] {
    [
        ("oxi-ssl", oxi_ssl().to_path_buf()),
        ("oracle", oracle.path.clone()),
    ]
}

/// The oracles, or none, which skips the test after saying so.
fn live_oracles(test: &str) -> Vec<Oracle> {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no openssl oracle");
    }
    found
}

#[test]
fn receipts_pass_between_oxi_ssl_and_each_oracle() {
    for oracle in live_oracles("receipts_pass_between_oxi_ssl_and_each_oracle") {
        let mut failed = Vec::new();
        let mut runs = 0;
        for (requester, maker) in sides(&oracle) {
            for (receipt_signer, signer_binary) in sides(&oracle) {
                if requester == "oxi-ssl" && receipt_signer == "oxi-ssl" {
                    continue;
                }
                let name = format!("receipt-{}-{requester}-{receipt_signer}", oracle.version);
                let dir = folder(&name.replace(' ', "-"));
                let request = run(
                    &maker,
                    &dir,
                    &[
                        "cms",
                        "-sign",
                        "-signer",
                        "certs/RSA.pem",
                        "-inkey",
                        "keys/RSA.pem",
                        "-certfile",
                        "certs/int.pem",
                        "-in",
                        "content.txt",
                        "-nodetach",
                        "-receipt_request_from",
                        "x@example",
                        "-receipt_request_to",
                        "a@example",
                        "-outform",
                        "DER",
                        "-out",
                        "request.der",
                    ],
                );
                assert_eq!(request.status, Some(0), "{name}: {}", request.stderr);
                let signed = run(
                    &signer_binary,
                    &dir,
                    &[
                        "cms",
                        "-sign_receipt",
                        "-inform",
                        "DER",
                        "-in",
                        "request.der",
                        "-signer",
                        "certs/P-256.pem",
                        "-inkey",
                        "keys/P-256.pem",
                        "-certfile",
                        "certs/int.pem",
                        "-outform",
                        "PEM",
                        "-out",
                        "receipt.pem",
                    ],
                );
                assert_eq!(signed.status, Some(0), "{name}: {}", signed.stderr);
                for (verifier, binary) in sides(&oracle) {
                    runs += 1;
                    let verified = run(
                        &binary,
                        &dir,
                        &[
                            "cms",
                            "-verify_receipt",
                            "receipt.pem",
                            "-rctform",
                            "PEM",
                            "-inform",
                            "DER",
                            "-in",
                            "request.der",
                            "-CAfile",
                            "certs/ca.pem",
                        ],
                    );
                    if verified.status != Some(0) || verified.lines() != ["Verification successful"]
                    {
                        failed.push(format!(
                            "{name}, verified by {verifier}: {}",
                            verified.stderr
                        ));
                    }
                    let printed = run(
                        &binary,
                        &dir,
                        &[
                            "cms",
                            "-verify",
                            "-inform",
                            "DER",
                            "-in",
                            "request.der",
                            "-CAfile",
                            "certs/ca.pem",
                            "-receipt_request_print",
                        ],
                    );
                    let listed = printed
                        .stderr
                        .contains("Receipts From List:\n    email:x@example\n")
                        && printed
                            .stderr
                            .contains("Receipts To:\n    email:a@example\n");
                    if printed.status != Some(0) || !listed {
                        failed.push(format!("{name}, printed by {verifier}: {}", printed.stderr));
                    }
                }
            }
        }
        println!(
            "receipts with {}: {runs} runs, {} failed",
            oracle.version,
            failed.len()
        );
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

#[test]
fn resigned_messages_verify_on_each_side() {
    for oracle in live_oracles("resigned_messages_verify_on_each_side") {
        let mut failed = Vec::new();
        for (maker, binary) in sides(&oracle) {
            let name = format!("resign-{}-{maker}", oracle.version).replace(' ', "-");
            let dir = folder(&name);
            let first = run(
                &binary,
                &dir,
                &[
                    "cms",
                    "-sign",
                    "-signer",
                    "certs/RSA.pem",
                    "-inkey",
                    "keys/RSA.pem",
                    "-certfile",
                    "certs/int.pem",
                    "-in",
                    "content.txt",
                    "-nodetach",
                    "-outform",
                    "DER",
                    "-out",
                    "first.der",
                ],
            );
            assert_eq!(first.status, Some(0), "{name}: {}", first.stderr);
            let resigned = run(
                &binary,
                &dir,
                &[
                    "cms",
                    "-resign",
                    "-inform",
                    "DER",
                    "-in",
                    "first.der",
                    "-signer",
                    "certs/P-256.pem",
                    "-inkey",
                    "keys/P-256.pem",
                    "-signer",
                    "certs/P-384.pem",
                    "-inkey",
                    "keys/P-384.pem",
                    "-md",
                    "sha256",
                    "-outform",
                    "DER",
                    "-out",
                    "resigned.der",
                ],
            );
            assert_eq!(resigned.status, Some(0), "{name}: {}", resigned.stderr);
            for (verifier, other) in sides(&oracle) {
                // -verify_partial came in 4.1; before it, every signer must
                // pass for the message to verify.
                let partial = verifier == "oxi-ssl" || oracle.at_least(4, 1);
                let mut args = vec![
                    "cms",
                    "-verify",
                    "-inform",
                    "DER",
                    "-in",
                    "resigned.der",
                    "-CAfile",
                    "certs/ca.pem",
                ];
                if partial {
                    args.push("-verify_partial");
                }
                let verified = run(&other, &dir, &args);
                let signers = verified
                    .lines()
                    .iter()
                    .filter(|line| line.contains("Verification successful (cert: success, attrs: success, content: success)"))
                    .count();
                if verified.status != Some(0) || (partial && signers != 3) {
                    failed.push(format!(
                        "{name}, verified by {verifier}: {}",
                        verified.stderr
                    ));
                }
                if verified.stdout
                    != b"Content-Type: text/plain\r\n\r\nA round trip\r\nof two lines.\r\n"
                {
                    failed.push(format!("{name}, verified by {verifier}: content"));
                }
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

#[test]
fn camellia_aria_ecb_des_ede_and_cofactor_messages_decrypt_on_each_side() {
    let forms: &[(&str, &[&str], &[&str])] = &[
        (
            "aria128-ktri",
            &["-aria128", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "aria192-kari",
            &["-aria192", "-recip", "certs/ecdh.pem"],
            &["-inkey", "keys/ecdh.pem"],
        ),
        (
            "aria256-kek",
            &[
                "-aria256",
                "-secretkey",
                "000102030405060708090a0b0c0d0e0f",
                "-secretkeyid",
                "01",
            ],
            &[
                "-secretkey",
                "000102030405060708090a0b0c0d0e0f",
                "-secretkeyid",
                "01",
            ],
        ),
        (
            "aria-128-cbc-pwri",
            &["-aria-128-cbc", "-pwri_password", "fixture"],
            &["-pwri_password", "fixture"],
        ),
        (
            "aria-256-ecb-ktri",
            &["-aria-256-ecb", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "aria-192-ecb-pwri",
            &["-aria-192-ecb", "-pwri_password", "fixture"],
            &["-pwri_password", "fixture"],
        ),
        (
            "camellia128-ktri",
            &["-camellia128", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "camellia192-kari",
            &["-camellia192", "-recip", "certs/ecdh.pem"],
            &["-inkey", "keys/ecdh.pem"],
        ),
        (
            "camellia256-pwri",
            &["-camellia256", "-pwri_password", "fixture"],
            &["-pwri_password", "fixture"],
        ),
        (
            "camellia128-ecb-ktri",
            &["-camellia-128-ecb", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "aes128-ecb-ktri",
            &["-aes-128-ecb", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "aes256-ecb-kari",
            &["-aes-256-ecb", "-recip", "certs/ecdh.pem"],
            &["-inkey", "keys/ecdh.pem"],
        ),
        (
            "aes192-ecb-pwri",
            &["-aes-192-ecb", "-pwri_password", "fixture"],
            &["-pwri_password", "fixture"],
        ),
        (
            "des-ede-ktri",
            &["-des-ede", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "des-ede-ecb-kari",
            &["-des-ede-ecb", "-recip", "certs/ecdh.pem"],
            &["-inkey", "keys/ecdh.pem"],
        ),
        (
            "des-ede-kek",
            &[
                "-des-ede",
                "-secretkey",
                "000102030405060708090a0b0c0d0e0f",
                "-secretkeyid",
                "01",
            ],
            &[
                "-secretkey",
                "000102030405060708090a0b0c0d0e0f",
                "-secretkeyid",
                "01",
            ],
        ),
        (
            "des-ede-pwri",
            &["-des-ede", "-pwri_password", "fixture"],
            &["-pwri_password", "fixture"],
        ),
        (
            "cofactor-p256",
            &[
                "-recip",
                "certs/ecdh.pem",
                "-keyopt",
                "ecdh_cofactor_mode:1",
            ],
            &["-inkey", "keys/ecdh.pem"],
        ),
        (
            "cofactor-p384-sha384",
            &[
                "-recip",
                "certs/p384.pem",
                "-keyopt",
                "ecdh_cofactor_mode:1",
                "-keyopt",
                "ecdh_kdf_md:sha384",
            ],
            &["-inkey", "keys/p384.pem"],
        ),
        (
            "cofactor-p521-sha512",
            &[
                "-aes-256-cbc",
                "-recip",
                "certs/p521.pem",
                "-keyopt",
                "ecdh_kdf_md:sha512",
                "-keyopt",
                "ecdh_cofactor_mode:1",
            ],
            &["-inkey", "keys/p521.pem"],
        ),
    ];
    let smime_forms: &[(&str, &[&str], &[&str])] = &[
        (
            "aria256-ktri",
            &["-aria256", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "aria-128-ecb-ktri",
            &["-aria-128-ecb", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "aes-256-ecb-ktri",
            &["-aes-256-ecb", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "des-ede-ktri",
            &["-des-ede", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
    ];
    let runs = forms
        .iter()
        .map(|form| ("cms", form))
        .chain(smime_forms.iter().map(|form| ("smime", form)));
    for oracle in
        live_oracles("camellia_aria_ecb_des_ede_and_cofactor_messages_decrypt_on_each_side")
    {
        let mut failed = Vec::new();
        for (command, (label, encrypt, decrypt)) in runs.clone() {
            for (maker, binary) in sides(&oracle) {
                let name =
                    format!("enc-{}-{command}-{label}-{maker}", oracle.version).replace(' ', "-");
                let dir = folder(&name);
                let mut args = vec![
                    command,
                    "-encrypt",
                    "-in",
                    "content.txt",
                    "-outform",
                    "DER",
                    "-out",
                    "m.der",
                ];
                args.extend_from_slice(encrypt);
                let made = run(&binary, &dir, &args);
                assert_eq!(made.status, Some(0), "{name}: {}", made.stderr);
                for (reader, other) in sides(&oracle) {
                    let mut args = vec![command, "-decrypt", "-inform", "DER", "-in", "m.der"];
                    args.extend_from_slice(decrypt);
                    let opened = run(&other, &dir, &args);
                    let content = fs::read(dir.join("content.txt")).expect("content");
                    if opened.status != Some(0) || opened.stdout != content {
                        failed.push(format!("{name}, decrypted by {reader}: {}", opened.stderr));
                    }
                }
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

/// ARIA in CFB, OFB, CTR and GCM mode, AES in CFB and OFB mode and
/// Camellia in CFB, OFB and CTR mode, which 4.1.1 takes as content, at
/// each key size, to key transport, and in each mode to a key agreement, a
/// KEK and, with a CBC `-kekcipher` of the same family, which 3.5 does not
/// take, a password recipient: each side's message decrypts on both, with
/// `cms` and, for the modes PKCS #7 takes, `smime`.
#[test]
fn stream_and_gcm_modes_decrypt_on_each_side() {
    let families: [(&str, &[&str], &str); 3] = [
        ("aria", &["cfb", "ofb", "ctr", "gcm"], "aria-128-cbc"),
        ("aes", &["cfb", "ofb"], "aes-128-cbc"),
        ("camellia", &["cfb", "ofb", "ctr"], "camellia-128-cbc"),
    ];
    let mut runs: Vec<(&str, String, Vec<&str>, Vec<&str>)> = Vec::new();
    for (family, mode, kek_cipher) in families
        .iter()
        .flat_map(|(family, modes, kek)| modes.iter().map(move |mode| (*family, *mode, *kek)))
    {
        for size in ["128", "192", "256"] {
            let cipher = format!("-{family}-{size}-{mode}");
            runs.push((
                "cms",
                cipher.clone(),
                vec!["certs/RSA.pem"],
                vec!["-inkey", "keys/RSA.pem"],
            ));
            if mode != "gcm" {
                runs.push((
                    "smime",
                    cipher,
                    vec!["certs/RSA.pem"],
                    vec!["-inkey", "keys/RSA.pem"],
                ));
            }
        }
        let cipher = format!("-{family}-192-{mode}");
        runs.push((
            "cms",
            cipher.clone(),
            vec!["-recip", "certs/ecdh.pem"],
            vec!["-inkey", "keys/ecdh.pem"],
        ));
        let kek = vec![
            "-secretkey",
            "000102030405060708090a0b0c0d0e0f",
            "-secretkeyid",
            "01",
        ];
        runs.push(("cms", cipher.clone(), kek.clone(), kek));
        runs.push((
            "cms",
            cipher,
            vec!["-pwri_password", "fixture", "-kekcipher", kek_cipher],
            vec!["-pwri_password", "fixture"],
        ));
    }
    for oracle in live_oracles("stream_and_gcm_modes_decrypt_on_each_side") {
        let mut failed = Vec::new();
        let mut opened_count = 0;
        for (index, (command, cipher, encrypt, decrypt)) in runs.iter().enumerate() {
            if encrypt.contains(&"-kekcipher") && !oracle.at_least(4, 0) {
                continue;
            }
            for (maker, binary) in sides(&oracle) {
                let name = format!("stream-{}-{index}-{maker}", oracle.version).replace(' ', "-");
                let dir = folder(&name);
                let mut args = vec![
                    *command,
                    "-encrypt",
                    cipher.as_str(),
                    "-in",
                    "content.txt",
                    "-outform",
                    "DER",
                    "-out",
                    "m.der",
                ];
                args.extend_from_slice(encrypt);
                let made = run(&binary, &dir, &args);
                assert_eq!(made.status, Some(0), "{name} {args:?}: {}", made.stderr);
                for (reader, other) in sides(&oracle) {
                    let mut args = vec![*command, "-decrypt", "-inform", "DER", "-in", "m.der"];
                    args.extend_from_slice(decrypt);
                    let opened = run(&other, &dir, &args);
                    let content = fs::read(dir.join("content.txt")).expect("content");
                    opened_count += 1;
                    if opened.status != Some(0) || opened.stdout != content {
                        failed.push(format!(
                            "{command} {cipher} {encrypt:?} by {maker}, decrypted by {reader}: {}",
                            opened.stderr
                        ));
                    }
                }
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
        eprintln!(
            "{}: {opened_count} stream and GCM decryptions",
            oracle.version
        );
    }
}

/// A decryption that fails gives one error and no content: an ARIA-GCM
/// message with one bit of its tag flipped, and one whose content key the
/// wrong RSA key opens, so that the oracle's countermeasure, and
/// oxi-ssl's, give a random key whose tag does not check. Both sides refuse
/// each, with the same exit code and lines, and write nothing.
#[test]
fn aria_gcm_failures_give_one_error_and_no_content() {
    for oracle in live_oracles("aria_gcm_failures_give_one_error_and_no_content") {
        let mut failed = Vec::new();
        for (maker, binary) in sides(&oracle) {
            let name = format!("aria-gcm-fail-{}-{maker}", oracle.version).replace(' ', "-");
            let dir = folder(&name);
            let made = run(
                &binary,
                &dir,
                &[
                    "cms",
                    "-encrypt",
                    "-aria-256-gcm",
                    "-in",
                    "content.txt",
                    "-outform",
                    "DER",
                    "-out",
                    "m.der",
                    "certs/RSA.pem",
                ],
            );
            assert_eq!(made.status, Some(0), "{name}: {}", made.stderr);
            let mut message = fs::read(dir.join("m.der")).expect("m.der");
            if let Some(last) = message.last_mut() {
                *last ^= 1;
            }
            fs::write(dir.join("tag.der"), &message).expect("tag.der");
            let tries: [(&str, &str); 2] =
                [("tag.der", "keys/RSA.pem"), ("m.der", "keys/rsa2.pem")];
            for (file, key) in tries {
                let outcomes: Vec<(Option<i32>, Vec<u8>, Vec<String>)> = sides(&oracle)
                    .iter()
                    .map(|(_, reader)| {
                        let opened = run(
                            reader,
                            &dir,
                            &[
                                "cms", "-decrypt", "-inform", "DER", "-in", file, "-inkey", key,
                            ],
                        );
                        let lines = opened
                            .lines()
                            .iter()
                            .map(|line| (*line).to_string())
                            .collect();
                        (opened.status, opened.stdout, lines)
                    })
                    .collect();
                for (side, (status, stdout, _)) in ["oxi-ssl", "oracle"].iter().zip(&outcomes) {
                    if *status != Some(4) || !stdout.is_empty() {
                        failed.push(format!(
                            "{name} {file} {key}, read by {side}: {status:?}, {} bytes out",
                            stdout.len()
                        ));
                    }
                }
                if outcomes[0].2 != outcomes[1].2 {
                    failed.push(format!(
                        "{name} {file} {key}: lines {:?} and {:?}",
                        outcomes[0].2, outcomes[1].2
                    ));
                }
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

/// A stream mode has no padding or tag, so a wrong content key gives other
/// bytes on both sides; what fails is the recipient: a KEK message under
/// the wrong key, and a password message, its key wrapped with a CBC
/// `-kekcipher` (4.x only), under the wrong password, and the same for
/// two-key Triple-DES in ECB mode, its password wrap under the content
/// cipher. Both sides refuse each with exit 4, the same lines, and no
/// content.
#[test]
fn stream_mode_recipient_failures_give_one_error_and_no_content() {
    let kek = [
        "-secretkey",
        "000102030405060708090a0b0c0d0e0f",
        "-secretkeyid",
        "01",
    ];
    let wrong_kek = [
        "-secretkey",
        "000102030405060708090a0b0c0d0e0e",
        "-secretkeyid",
        "01",
    ];
    let tries: [(&str, Vec<&str>, Vec<&str>); 6] = [
        ("-aes-192-ofb", kek.to_vec(), wrong_kek.to_vec()),
        ("-des-ede", kek.to_vec(), wrong_kek.to_vec()),
        (
            "-des-ede",
            vec!["-pwri_password", "fixture"],
            vec!["-pwri_password", "wrong"],
        ),
        ("-camellia-128-ctr", kek.to_vec(), wrong_kek.to_vec()),
        (
            "-aes-256-cfb",
            vec!["-pwri_password", "fixture", "-kekcipher", "aes-128-cbc"],
            vec!["-pwri_password", "wrong"],
        ),
        (
            "-camellia-256-ofb",
            vec![
                "-pwri_password",
                "fixture",
                "-kekcipher",
                "camellia-256-cbc",
            ],
            vec!["-pwri_password", "wrong"],
        ),
    ];
    for oracle in live_oracles("stream_mode_recipient_failures_give_one_error_and_no_content") {
        let mut failed = Vec::new();
        let mut refused = 0;
        for (index, (cipher, encrypt, decrypt)) in tries.iter().enumerate() {
            if encrypt.contains(&"-kekcipher") && !oracle.at_least(4, 0) {
                continue;
            }
            for (maker, binary) in sides(&oracle) {
                let name =
                    format!("stream-fail-{}-{index}-{maker}", oracle.version).replace(' ', "-");
                let dir = folder(&name);
                let mut args = vec![
                    "cms",
                    "-encrypt",
                    cipher,
                    "-in",
                    "content.txt",
                    "-outform",
                    "DER",
                    "-out",
                    "m.der",
                ];
                args.extend_from_slice(encrypt);
                let made = run(&binary, &dir, &args);
                assert_eq!(made.status, Some(0), "{name} {args:?}: {}", made.stderr);
                let mut args = vec!["cms", "-decrypt", "-inform", "DER", "-in", "m.der"];
                args.extend_from_slice(decrypt);
                let outcomes: Vec<(Option<i32>, Vec<u8>, Vec<String>)> = sides(&oracle)
                    .iter()
                    .map(|(_, reader)| {
                        let opened = run(reader, &dir, &args);
                        let lines = opened
                            .lines()
                            .iter()
                            .map(|line| (*line).to_string())
                            .collect();
                        (opened.status, opened.stdout, lines)
                    })
                    .collect();
                for (side, (status, stdout, _)) in ["oxi-ssl", "oracle"].iter().zip(&outcomes) {
                    refused += 1;
                    if *status != Some(4) || !stdout.is_empty() {
                        failed.push(format!(
                            "{name} {cipher}, read by {side}: {status:?}, {} bytes out",
                            stdout.len()
                        ));
                    }
                }
                if outcomes[0].2 != outcomes[1].2 {
                    failed.push(format!(
                        "{name} {cipher}: lines {:?} and {:?}",
                        outcomes[0].2, outcomes[1].2
                    ));
                }
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
        eprintln!("{}: {refused} stream-mode refusals", oracle.version);
    }
}

/// Ciphers 4.1.1 takes as names and will not encrypt content with, one of
/// each way it fails (no identifier, an authenticated one without, one
/// whose parameters it cannot set, key wrap over content that is not whole
/// 8-byte blocks, Triple-DES CFB, which PKCS #7 cannot name, and GCM,
/// CCM and ChaCha20-Poly1305 in PKCS #7), through `cms` and `smime`, in each output format, with
/// `-stream` and without, to standard output and to `-out`, and for `cms`
/// under `-noout` and to a password recipient (but under RFC 3217's wrap,
/// where the oracle crashes): both sides exit alike, say the same lines
/// with the error stack where the oracle's is, and write the same bytes,
/// to standard output and to the file, which the oracle opens before it
/// fails. 4.x only.
#[test]
fn refused_ciphers_fail_where_the_oracle_fails() {
    let ciphers: [(&str, bool); 13] = [
        ("-aes-128-ctr", true),
        ("-chacha20", true),
        ("-des-ede3", true),
        ("-aes-256-ocb", true),
        ("-aria-128-ccm", true),
        ("-aes-128-xts", true),
        ("-id-aes128-wrap", true),
        ("-id-smime-alg-CMS3DESwrap", true),
        ("-des-ede3-cfb8", true),
        ("-des-ede3-cfb", true),
        ("-aes-128-gcm", false),
        ("-aes-256-ccm", false),
        ("-chacha20-poly1305", false),
    ];
    let mut lines_of_args: Vec<Vec<&str>> = Vec::new();
    for (cipher, in_cms) in ciphers {
        for command in ["cms", "smime"] {
            if command == "cms" && !in_cms {
                continue;
            }
            let mut ends: Vec<Vec<&str>> = vec![
                vec!["certs/RSA.pem"],
                vec!["-out", "out.bin", "certs/RSA.pem"],
            ];
            if command == "cms" {
                ends.push(vec!["-noout", "certs/RSA.pem"]);
                // The oracle crashes on a password recipient under RFC
                // 3217's wrap.
                if cipher != "-id-smime-alg-CMS3DESwrap" {
                    ends.push(vec!["-out", "out.bin", "-pwri_password", "x"]);
                }
            }
            for form in ["SMIME", "PEM", "DER"] {
                for stream in [&[][..], &["-stream"][..]] {
                    for end in &ends {
                        let mut args = vec![
                            command,
                            "-encrypt",
                            cipher,
                            "-in",
                            "content.txt",
                            "-outform",
                            form,
                        ];
                        args.extend_from_slice(stream);
                        args.extend_from_slice(end);
                        lines_of_args.push(args);
                    }
                }
            }
        }
    }
    for oracle in live_oracles("refused_ciphers_fail_where_the_oracle_fails") {
        if !oracle.at_least(4, 0) {
            continue;
        }
        let mut failed = Vec::new();
        for (index, args) in lines_of_args.iter().enumerate() {
            let name = format!("refused-{}-{index}", oracle.version).replace(' ', "-");
            let outcomes: Vec<_> = sides(&oracle)
                .iter()
                .map(|(side, binary)| {
                    let dir = folder(&format!("{name}-{side}"));
                    let ran = run(binary, &dir, args);
                    let file = fs::read(dir.join("out.bin")).ok();
                    let mut lines: Vec<&str> = ran
                        .stderr
                        .lines()
                        .map(|line| {
                            if line.contains(":error:") {
                                "<stack>"
                            } else {
                                line
                            }
                        })
                        .collect();
                    lines.dedup();
                    let lines: Vec<String> = lines.into_iter().map(str::to_string).collect();
                    (ran.status, lines, ran.stdout, file)
                })
                .collect();
            let refused = outcomes[0].0 != Some(0) || args.contains(&"-noout");
            if !refused || outcomes[0] != outcomes[1] {
                let show = |(status, lines, stdout, file): &(_, _, Vec<u8>, _)| {
                    format!(
                        "{status:?} {lines:?} {} bytes out, file {file:?}",
                        stdout.len()
                    )
                };
                failed.push(format!(
                    "{args:?}: oxi-ssl {}, oracle {}",
                    show(&outcomes[0]),
                    show(&outcomes[1])
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
        eprintln!(
            "{}: {} refused encryptions alike",
            oracle.version,
            lines_of_args.len()
        );
    }
}

/// RFC 3217's Triple-DES key wrap run over content of whole 8-byte blocks,
/// which 4.1.1 writes (`-id-smime-alg-CMS3DESwrap`, `-DES3-WRAP`): each
/// side's message, with `cms` to key transport, key agreement, KEK (16-
/// and 24-byte keys), password (under an AES-128-CBC `-kekcipher`, which
/// 3.5 does not take; without one the oracle crashes) and, on 4.x, ML-KEM
/// recipients, and with `smime` to key transport, with `-stream` and
/// without, decrypts on both sides to the content: empty (without
/// `-stream`, where the oracle refuses it), 8, 64, and 4,072 bytes, the
/// most the oracles read. A wrong KEK or password fails on both sides with
/// exit 4, the same lines, and no content; a changed byte fails oxi-ssl's
/// checksum the same way, where the oracles print nothing and exit 0.
#[test]
fn des3_wrap_content_passes_between_oxi_ssl_and_each_oracle() {
    const KEK: &str = "000102030405060708090a0b0c0d0e0f";
    const KEK24: &str = "000102030405060708090a0b0c0d0e0f1011121314151617";
    let recipients: &[(&str, &str, &[&str], &[&str])] = &[
        (
            "cms",
            "ktri",
            &["-id-smime-alg-CMS3DESwrap", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
        (
            "cms",
            "kari",
            &["-DES3-WRAP", "-recip", "certs/ecdh.pem"],
            &["-inkey", "keys/ecdh.pem"],
        ),
        (
            "cms",
            "kek",
            &[
                "-id-smime-alg-CMS3DESwrap",
                "-secretkey",
                KEK,
                "-secretkeyid",
                "01",
            ],
            &["-secretkey", KEK, "-secretkeyid", "01"],
        ),
        (
            "cms",
            "kek24",
            &["-DES3-WRAP", "-secretkey", KEK24, "-secretkeyid", "02"],
            &["-secretkey", KEK24, "-secretkeyid", "02"],
        ),
        (
            "cms",
            "pwri",
            &[
                "-id-smime-alg-CMS3DESwrap",
                "-pwri_password",
                "fixture",
                "-kekcipher",
                "aes-128-cbc",
            ],
            &["-pwri_password", "fixture"],
        ),
        (
            "cms",
            "kem",
            &["-id-smime-alg-CMS3DESwrap", "-recip", "certs/kem.pem"],
            &["-inkey", "keys/kem.pem"],
        ),
        (
            "smime",
            "ktri",
            &["-des3-wrap", "certs/RSA.pem"],
            &["-inkey", "keys/RSA.pem"],
        ),
    ];
    let lengths = [0usize, 8, 64, 4072];
    for oracle in live_oracles("des3_wrap_content_passes_between_oxi_ssl_and_each_oracle") {
        let mut failed = Vec::new();
        let mut passed = 0;
        for &(command, label, encrypt, decrypt) in recipients {
            if label == "kem" && !oracle.at_least(4, 0) {
                continue;
            }
            for len in lengths {
                for stream in [false, true] {
                    if stream && len == 0 {
                        continue;
                    }
                    for (maker, binary) in sides(&oracle) {
                        if label == "pwri" && maker == "oracle" && !oracle.at_least(4, 0) {
                            continue;
                        }
                        let name = format!(
                            "des3-wrap-{}-{command}-{label}-{len}-{stream}-{maker}",
                            oracle.version
                        )
                        .replace(' ', "-");
                        let dir = folder(&name);
                        let content: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
                        fs::write(dir.join("content.bin"), &content).expect("content");
                        let mut args = vec![
                            command,
                            "-encrypt",
                            "-binary",
                            "-in",
                            "content.bin",
                            "-outform",
                            "DER",
                            "-out",
                            "m.der",
                        ];
                        if stream {
                            args.push("-stream");
                        }
                        args.extend_from_slice(encrypt);
                        let made = run(&binary, &dir, &args);
                        assert_eq!(made.status, Some(0), "{name}: {}", made.stderr);
                        for (reader, other) in sides(&oracle) {
                            let mut args = vec![
                                command, "-decrypt", "-binary", "-inform", "DER", "-in", "m.der",
                            ];
                            args.extend_from_slice(decrypt);
                            let opened = run(&other, &dir, &args);
                            if opened.status == Some(0) && opened.stdout == content {
                                passed += 1;
                            } else {
                                failed.push(format!(
                                    "{name}, decrypted by {reader}: {:?} {}",
                                    opened.status, opened.stderr
                                ));
                            }
                        }
                    }
                }
            }
        }
        // Failures, on a message oxi-ssl writes.
        let dir = folder(&format!("des3-wrap-fail-{}", oracle.version).replace(' ', "-"));
        fs::write(dir.join("content.bin"), [0x5a; 64]).expect("content");
        let make = |out: &str, recipient: &[&str]| {
            let mut args = vec![
                "cms",
                "-encrypt",
                "-binary",
                "-id-smime-alg-CMS3DESwrap",
                "-in",
                "content.bin",
                "-outform",
                "DER",
                "-out",
                out,
            ];
            args.extend_from_slice(recipient);
            let made = run(oxi_ssl(), &dir, &args);
            assert_eq!(made.status, Some(0), "{out}: {}", made.stderr);
        };
        make("kek.der", &["-secretkey", KEK, "-secretkeyid", "01"]);
        make(
            "pwri.der",
            &["-pwri_password", "fixture", "-kekcipher", "aes-128-cbc"],
        );
        make("ktri.der", &["certs/RSA.pem"]);
        let mut changed = fs::read(dir.join("ktri.der")).expect("ktri.der");
        if let Some(last) = changed.last_mut() {
            *last ^= 1;
        }
        fs::write(dir.join("changed.der"), &changed).expect("changed.der");
        let tries: [(&str, &[&str], bool); 3] = [
            (
                "kek.der",
                &[
                    "-secretkey",
                    "000102030405060708090a0b0c0d0e0e",
                    "-secretkeyid",
                    "01",
                ],
                true,
            ),
            ("pwri.der", &["-pwri_password", "wrong"], true),
            ("changed.der", &["-inkey", "keys/RSA.pem"], false),
        ];
        for (file, key, alike) in tries {
            let mut args = vec!["cms", "-decrypt", "-binary", "-inform", "DER", "-in", file];
            args.extend_from_slice(key);
            let outcomes: Vec<(Option<i32>, Vec<u8>, Vec<String>)> = sides(&oracle)
                .iter()
                .map(|(_, reader)| {
                    let opened = run(reader, &dir, &args);
                    let lines = opened.lines().iter().map(|l| (*l).to_string()).collect();
                    (opened.status, opened.stdout, lines)
                })
                .collect();
            let (status, stdout, _) = &outcomes[0];
            if *status != Some(4) || !stdout.is_empty() {
                failed.push(format!(
                    "{file}, read by oxi-ssl: {status:?}, {} bytes out",
                    stdout.len()
                ));
            }
            if !outcomes[1].1.is_empty() {
                failed.push(format!("{file}, read by the oracle: content"));
            }
            if alike && outcomes[0] != outcomes[1] {
                failed.push(format!("{file}: {:?} and {:?}", outcomes[0], outcomes[1]));
            }
        }
        // A password recipient with no -kekcipher, and the wrap as one,
        // where the oracle crashes: oxi-ssl refuses each and writes nothing.
        let refusals: [(&[&str], i32, &str); 2] = [
            (
                &["-id-smime-alg-CMS3DESwrap", "-pwri_password", "x"],
                3,
                "cipher operation failed",
            ),
            (
                &["-aes128", "-pwri_password", "x", "-kekcipher", "des3-wrap"],
                1,
                "cms: Unknown option or cipher: des3-wrap",
            ),
        ];
        for (options, code, said) in refusals {
            let mut args = vec![
                "cms",
                "-encrypt",
                "-binary",
                "-in",
                "content.bin",
                "-out",
                "refused.der",
            ];
            args.extend_from_slice(options);
            let refused = run(oxi_ssl(), &dir, &args);
            let written = fs::read(dir.join("refused.der")).unwrap_or_default();
            if refused.status != Some(code) || !refused.stderr.contains(said) || !written.is_empty()
            {
                failed.push(format!(
                    "{options:?}: {:?} {}, {} bytes written",
                    refused.status,
                    refused.stderr,
                    written.len()
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
        eprintln!("{}: {passed} DES3-WRAP round trips", oracle.version);
    }
}

#[test]
fn pss_settings_verify_on_each_side() {
    let settings: &[&[&str]] = &[
        &["-keyopt", "rsa_pss_saltlen:0"],
        &["-keyopt", "rsa_pss_saltlen:20"],
        &["-keyopt", "rsa_pss_saltlen:max"],
        &["-keyopt", "rsa_pss_saltlen:auto-digestmax"],
        &[
            "-keyopt",
            "rsa_pss_saltlen:digest",
            "-keyopt",
            "rsa_mgf1_md:sha384",
        ],
        &[
            "-keyopt",
            "rsa_pss_saltlen:-2",
            "-keyopt",
            "rsa_mgf1_md:sha1",
            "-md",
            "sha512",
        ],
    ];
    for oracle in live_oracles("pss_settings_verify_on_each_side") {
        let mut failed = Vec::new();
        for (index, setting) in settings.iter().enumerate() {
            for (maker, binary) in sides(&oracle) {
                let name = format!("pss-{}-{index}-{maker}", oracle.version).replace(' ', "-");
                let dir = folder(&name);
                let mut args = vec![
                    "cms",
                    "-sign",
                    "-signer",
                    "certs/RSA.pem",
                    "-inkey",
                    "keys/RSA.pem",
                    "-certfile",
                    "certs/int.pem",
                    "-keyopt",
                    "rsa_padding_mode:pss",
                    "-in",
                    "content.txt",
                    "-nodetach",
                    "-outform",
                    "DER",
                    "-out",
                    "m.der",
                ];
                args.extend_from_slice(setting);
                let made = run(&binary, &dir, &args);
                assert_eq!(made.status, Some(0), "{name}: {}", made.stderr);
                for (verifier, other) in sides(&oracle) {
                    let verified = run(
                        &other,
                        &dir,
                        &[
                            "cms",
                            "-verify",
                            "-inform",
                            "DER",
                            "-in",
                            "m.der",
                            "-CAfile",
                            "certs/ca.pem",
                        ],
                    );
                    if verified.status != Some(0) {
                        failed.push(format!(
                            "{name} {setting:?}, verified by {verifier}: {}",
                            verified.stderr
                        ));
                    }
                }
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }
}

/// The ED25519 signer of the fixtures, which signs the same way every
/// time.
fn ed25519(dir: &Path) -> (Certificate, PrivateKey) {
    let certificate =
        Certificate::from_pem(&fs::read(dir.join("certs").join("ED25519.pem")).expect("cert"))
            .expect("certificate");
    let key = PrivateKey::from_pem(&fs::read(dir.join("keys").join("ED25519.pem")).expect("key"))
        .expect("key");
    (certificate, key)
}

/// A message attached and signed by ED25519, with `int.pem`, whose signer
/// carries `extra` as signed attributes.
fn signed_with(
    dir: &Path,
    content: &[u8],
    content_type: Option<oxi_ssl::asn1::ObjectIdentifier>,
    extra: Vec<Attribute>,
) -> Vec<u8> {
    let (certificate, key) = ed25519(dir);
    let int = Certificate::from_pem(&fs::read(dir.join("certs").join("int.pem")).expect("int"))
        .expect("int");
    let mut signer = Signer::new(&certificate, &key).expect("signer");
    for attribute in extra {
        signer = signer.signed_attribute(attribute);
    }
    let mut builder = SignedDataBuilder::new(content)
        .attached()
        .signer(signer)
        .certificate(int);
    if let Some(content_type) = content_type {
        builder = builder.content_type(content_type);
    }
    builder
        .sign_deterministic()
        .expect("signs")
        .to_der()
        .expect("DER")
}

/// A receipt to check: its label, its content, its content type (data
/// when `None`), and its signer's attributes besides the content type and
/// the digest.
type ReceiptCase = (
    &'static str,
    Vec<u8>,
    Option<oxi_ssl::asn1::ObjectIdentifier>,
    Vec<Attribute>,
);

#[test]
fn malformed_receipts_and_requests_fail_as_the_oracles_fail() {
    let oracles = live_oracles("malformed_receipts_and_requests_fail_as_the_oracles_fail");
    let Some(oracle) = oracles.iter().find(|oracle| oracle.at_least(4, 1)) else {
        return;
    };
    let dir = folder("malformed");
    let to = vec![vec![GeneralName::Rfc822Name("a@example".into())]];
    let request = |from: ReceiptsFrom, identifier: Vec<u8>| ReceiptRequest {
        signed_content_identifier: identifier,
        receipts_from: from,
        receipts_to: to.clone(),
    };
    let content = b"Content-Type: text/plain\r\n\r\nA receipt\r\n";
    // Requests: a value that does not parse, an unknown allOrFirstTier, a
    // name of another kind, and an empty identifier.
    let requests: Vec<(&str, Attribute)> = vec![
        (
            "garbage",
            Attribute::single(oid::RECEIPT_REQUEST, vec![0x04, 0x01, 0x00]),
        ),
        (
            "unknown-tier",
            request(ReceiptsFrom::AllOrFirstTier(7), vec![1; 32]).attribute(),
        ),
        (
            "dns-name",
            ReceiptRequest {
                receipts_to: vec![vec![GeneralName::DnsName("host.example".into())]],
                ..request(ReceiptsFrom::AllOrFirstTier(0), vec![2; 4])
            }
            .attribute(),
        ),
        (
            "empty-identifier",
            request(ReceiptsFrom::AllOrFirstTier(1), Vec::new()).attribute(),
        ),
    ];
    let mut failed = Vec::new();
    for (label, attribute) in requests {
        let file = format!("request-{label}.der");
        fs::write(
            dir.join(&file),
            signed_with(&dir, content, None, vec![attribute]),
        )
        .expect("write");
        for args in [
            vec![
                "cms",
                "-verify",
                "-inform",
                "DER",
                "-in",
                file.as_str(),
                "-CAfile",
                "certs/ca.pem",
                "-receipt_request_print",
            ],
            vec![
                "cms",
                "-sign_receipt",
                "-inform",
                "DER",
                "-in",
                file.as_str(),
                "-signer",
                "certs/ED25519.pem",
                "-inkey",
                "keys/ED25519.pem",
                "-no_signing_time",
                "-outform",
                "DER",
            ],
        ] {
            let ours = run(oxi_ssl(), &dir, &args);
            let theirs = run(&oracle.path, &dir, &args);
            if (ours.status, ours.lines(), &ours.stdout)
                != (theirs.status, theirs.lines(), &theirs.stdout)
            {
                failed.push(format!(
                    "{label} {:?}:\n oxi-ssl {:?} {}\n oracle {:?} {}",
                    args.get(1),
                    ours.status,
                    ours.stderr,
                    theirs.status,
                    theirs.stderr
                ));
            }
        }
    }
    // Receipts for request-unknown-tier.der that do not match it.
    let original =
        ContentInfo::from_ber(&fs::read(dir.join("request-unknown-tier.der")).expect("read"))
            .expect("parse");
    let signed = original.signed_data().expect("SignedData");
    let (receipt, digest) = signed.receipt().expect("receipt");
    let mut wrong_digest = digest.clone();
    wrong_digest[0] ^= 1;
    let receipts: Vec<ReceiptCase> = vec![
        (
            "good",
            receipt.to_der(),
            Some(oid::RECEIPT),
            vec![oxi_ssl::cms::message_signature_digest_attribute(&digest)],
        ),
        (
            "no-msgsigdigest",
            receipt.to_der(),
            Some(oid::RECEIPT),
            Vec::new(),
        ),
        (
            "wrong-msgsigdigest",
            receipt.to_der(),
            Some(oid::RECEIPT),
            vec![oxi_ssl::cms::message_signature_digest_attribute(
                &wrong_digest,
            )],
        ),
        (
            "wrong-identifier",
            Receipt {
                signed_content_identifier: vec![9; 32],
                ..receipt.clone()
            }
            .to_der(),
            Some(oid::RECEIPT),
            vec![oxi_ssl::cms::message_signature_digest_attribute(&digest)],
        ),
        (
            "wrong-content-type",
            Receipt {
                content_type: oid::SIGNED_DATA,
                ..receipt.clone()
            }
            .to_der(),
            Some(oid::RECEIPT),
            vec![oxi_ssl::cms::message_signature_digest_attribute(&digest)],
        ),
        (
            "no-signature-match",
            Receipt {
                originator_signature_value: vec![7; 64],
                ..receipt.clone()
            }
            .to_der(),
            Some(oid::RECEIPT),
            vec![oxi_ssl::cms::message_signature_digest_attribute(&digest)],
        ),
        (
            "not-a-receipt",
            vec![0x30, 0x03, 0x02, 0x01, 0x05],
            Some(oid::RECEIPT),
            vec![oxi_ssl::cms::message_signature_digest_attribute(&digest)],
        ),
        (
            "data",
            receipt.to_der(),
            None,
            vec![oxi_ssl::cms::message_signature_digest_attribute(&digest)],
        ),
    ];
    for (label, body, content_type, extra) in receipts {
        let file = format!("receipt-{label}.der");
        fs::write(
            dir.join(&file),
            signed_with(&dir, &body, content_type, extra),
        )
        .expect("write");
        let args = [
            "cms",
            "-verify_receipt",
            file.as_str(),
            "-rctform",
            "DER",
            "-inform",
            "DER",
            "-in",
            "request-unknown-tier.der",
            "-CAfile",
            "certs/ca.pem",
        ];
        let ours = run(oxi_ssl(), &dir, &args);
        let theirs = run(&oracle.path, &dir, &args);
        let same = ours.status == theirs.status
            && ours.lines() == theirs.lines()
            && ours.last_reason() == theirs.last_reason();
        if !same {
            failed.push(format!(
                "receipt {label}:\n oxi-ssl {:?} {}\n oracle {:?} {}",
                ours.status, ours.stderr, theirs.status, theirs.stderr
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
