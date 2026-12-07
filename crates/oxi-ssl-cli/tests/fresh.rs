//! What the recorded corpus cannot hold. Outputs made with fresh
//! randomness: an encrypted key, whose salt and IV are new each time, and
//! an RSA-PSS signature, whose salt is. Each is read back by `oxi-ssl`
//! under settings the corpus checks against the oracle: reading a DER key
//! with `-inform DER`, and verifying a PSS signature with a given salt
//! length. And `fd:` passphrases from descriptors a shell opens, each
//! with the outcome the oracle gives.
//! `crates/oxi-ssl-conformance/tests/cli_keys.rs` runs the same outputs
//! and descriptors through the oracles when one is installed.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod common;

/// A fresh folder for `test` holding the corpus's RSA and ED25519 keys, the
/// ED25519 key encrypted under `secret`, and `msg.txt` with its SHA-256
/// digest.
fn folder(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fresh-{test}"));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust/app-cases/files/keys");
    for name in [
        "ED25519.pem",
        "ED25519.enc.pem",
        "RSA.pem",
        "RSA.pub",
        "msg.txt",
        "msg.sha256",
    ] {
        fs::copy(keys.join(name), dir.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"));
    }
    dir
}

/// Runs `oxi-ssl` with `args` in `dir` and asserts that it succeeded.
fn ok(dir: &Path, args: &[&str]) -> Output {
    let child = Command::new(env!("CARGO_BIN_EXE_oxi-ssl"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{args:?}: {err}"));
    let output = common::finish(child, &format!("{args:?}"));
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// A key encrypted with `-outform DER` is an EncryptedPrivateKeyInfo in
/// DER, which reads back as DER only, from `genpkey` and from `pkey`.
#[test]
fn an_encrypted_key_written_as_der_is_der() {
    let dir = folder("der");
    let public = ok(&dir, &["pkey", "-in", "ED25519.pem", "-pubout"]).stdout;
    ok(
        &dir,
        &[
            "pkey",
            "-in",
            "ED25519.pem",
            "-aes128",
            "-passout",
            "pass:secret",
            "-outform",
            "DER",
            "-out",
            "pkey.der",
        ],
    );
    ok(
        &dir,
        &[
            "genpkey",
            "-algorithm",
            "ED25519",
            "-aes256",
            "-pass",
            "pass:secret",
            "-outform",
            "DER",
            "-out",
            "genpkey.der",
        ],
    );
    for file in ["pkey.der", "genpkey.der"] {
        let written = fs::read(dir.join(file)).unwrap_or_default();
        assert_eq!(written.first(), Some(&0x30), "{file} is not DER");
        let read = ok(
            &dir,
            &[
                "pkey",
                "-in",
                file,
                "-inform",
                "DER",
                "-passin",
                "pass:secret",
                "-pubout",
            ],
        );
        if file == "pkey.der" {
            assert_eq!(read.stdout, public, "{file} holds another key");
        }
    }
}

/// A PSS signature made without a salt length has a salt as long as the
/// digest, as the oracle's does, from `pkeyutl` and from `dgst`: it
/// verifies with a salt of exactly 32 bytes under SHA-256.
#[test]
fn a_pss_salt_is_as_long_as_the_digest_by_default() {
    let dir = folder("pss");
    ok(
        &dir,
        &[
            "pkeyutl",
            "-sign",
            "-inkey",
            "RSA.pem",
            "-in",
            "msg.sha256",
            "-pkeyopt",
            "digest:sha256",
            "-pkeyopt",
            "rsa_padding_mode:pss",
            "-out",
            "pkeyutl.sig",
        ],
    );
    ok(
        &dir,
        &[
            "dgst",
            "-sign",
            "RSA.pem",
            "-sigopt",
            "rsa_padding_mode:pss",
            "-out",
            "dgst.sig",
            "msg.txt",
        ],
    );
    for signature in ["pkeyutl.sig", "dgst.sig"] {
        let verified = ok(
            &dir,
            &[
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                "RSA.pub",
                "-in",
                "msg.sha256",
                "-sigfile",
                signature,
                "-pkeyopt",
                "digest:sha256",
                "-pkeyopt",
                "rsa_padding_mode:pss",
                "-pkeyopt",
                "rsa_pss_saltlen:32",
            ],
        );
        assert_eq!(
            verified.stdout, b"Signature Verified Successfully\n",
            "{signature}"
        );
    }
}

/// `fd:` passphrases from descriptors a shell opens, which only Unix can
/// hand a command.
#[cfg(unix)]
mod descriptors {
    use std::fs;
    use std::io::Read;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::folder;

    /// How long a command reading a descriptor may take.
    const DEADLINE: Duration = Duration::from_secs(20);

    /// Runs `oxi-ssl pkey -in ED25519.enc.pem` with `args` in `dir` from `sh`,
    /// which first opens `lines.txt` holding `lines` as descriptor 3 and then
    /// runs `setup`. Returns the exit code and stderr, or fails the test when
    /// the command does not end by the deadline.
    fn pkey_from_shell(
        dir: &Path,
        lines: &str,
        setup: &str,
        args: &[&str],
    ) -> (Option<i32>, String) {
        fs::write(dir.join("lines.txt"), lines).unwrap_or_else(|err| panic!("lines.txt: {err}"));
        let mut child = Command::new("sh")
            .current_dir(dir)
            .arg("-c")
            .arg(format!("exec 3<lines.txt; {setup} exec \"$0\" \"$@\""))
            .arg(env!("CARGO_BIN_EXE_oxi-ssl"))
            .args(["pkey", "-in", "ED25519.enc.pem"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("sh: {err}"));
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < DEADLINE => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{setup} {args:?} did not end");
                }
            }
        };
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        (status.code(), stderr)
    }

    /// The line a passphrase that cannot be read gives, and `pkey`'s line
    /// after it.
    const UNREAD: &str = "Error reading password from BIO\nError getting passwords\n";

    /// `fd:3` reads on from where descriptor 3 stands, after the line the
    /// shell read from it, so the passphrase is the second line.
    #[test]
    fn a_descriptor_is_read_from_where_it_stands() {
        let dir = folder("fd-offset");
        let (code, stderr) = pkey_from_shell(
            &dir,
            "first\nsecret\n",
            "read -r skip <&3;",
            &["-passin", "fd:3", "-noout"],
        );
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
    }

    /// `-passout fd:03` names the descriptor `-passin fd:3` read, in another
    /// spelling, so it reads on after all that the first read ahead, which is
    /// the whole of a short file, and finds nothing.
    #[test]
    fn another_spelling_of_a_descriptor_reads_on_after_the_first() {
        let dir = folder("fd-respelled");
        let args = [
            "-passin", "fd:3", "-passout", "fd:03", "-aes128", "-out", "out.pem",
        ];
        let (code, stderr) = pkey_from_shell(&dir, "secret\nnext\n", "", &args);
        assert_eq!((code, stderr.as_str()), (Some(1), UNREAD));
    }

    /// A descriptor open for writing only gives no passphrase, whether it is a
    /// file or the write end of a pipe, which the command must not wait on.
    #[test]
    fn a_descriptor_open_for_writing_only_is_not_read() {
        let dir = folder("fd-write-only");
        let file = pkey_from_shell(
            &dir,
            "secret\n",
            "exec 3>>lines.txt;",
            &["-passin", "fd:3", "-noout"],
        );
        let pipe = pkey_from_shell(&dir, "secret\n", "", &["-passin", "fd:1", "-noout"]);
        for (code, stderr) in [file, pipe] {
            assert_eq!((code, stderr.as_str()), (Some(1), UNREAD));
        }
    }
}
