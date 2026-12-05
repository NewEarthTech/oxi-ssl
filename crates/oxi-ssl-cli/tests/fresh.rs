//! Outputs made with fresh randomness, which the recorded corpus cannot
//! hold: an encrypted key, whose salt and IV are new each time, and an
//! RSA-PSS signature, whose salt is. Each is read back by `oxi-ssl` under
//! settings the corpus checks against the oracle: reading a DER key with
//! `-inform DER`, and verifying a PSS signature with a given salt length.
//! `crates/oxi-ssl-conformance/tests/cli_keys.rs` passes the same outputs
//! to the oracles when one is installed.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A fresh folder for `test` holding the corpus's RSA and ED25519 keys and
/// `msg.txt` with its SHA-256 digest.
fn folder(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fresh-{test}"));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust/app-cases/files/keys");
    for name in ["ED25519.pem", "RSA.pem", "RSA.pub", "msg.txt", "msg.sha256"] {
        fs::copy(keys.join(name), dir.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"));
    }
    dir
}

/// Runs `oxi-ssl` with `args` in `dir` and asserts that it succeeded.
fn ok(dir: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_oxi-ssl"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|err| panic!("{args:?}: {err}"));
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
