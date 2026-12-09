//! The files the `oxi-ssl` binary writes, which the recorded corpus does
//! not check: who may read a file that holds a secret, the `-writerand`
//! file named `-`, and what happens when a write fails.
//!
//! A write that fails is a deliberate difference from the oracle, which
//! exits 0 and loses the output, a newly generated private key included:
//! oxi-ssl says why and exits 1 (docs/research/cli-keys.md).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod common;

/// The ML-DSA-44 seed the key tests generate from; they run on Unix only.
#[cfg(unix)]
const SEED: &str = "hexseed:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// A fresh folder for `test` holding a copy of the corpus key fixtures and
/// `msg.txt`.
fn folder(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("files-{test}"));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust/app-cases/files/keys");
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    for name in [
        "ED25519.pem",
        "ML-KEM-512.pem",
        "ML-KEM-512.pub",
        "ML-KEM-512.ct",
        "msg.txt",
    ] {
        fs::copy(keys.join(name), dir.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"));
    }
    dir
}

fn oxi_ssl(dir: &Path, args: &[&str], stdout: Stdio) -> Output {
    let child = Command::new(env!("CARGO_BIN_EXE_oxi-ssl"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{args:?}: {err}"));
    common::finish(child, &format!("{args:?}"))
}

/// Runs `oxi-ssl` under the umask 022, through `sh`, so a file made with
/// the process's usual mode gets 0644 whatever the test runner's umask.
#[cfg(unix)]
fn oxi_ssl_umask_022(dir: &Path, args: &[&str]) -> Output {
    let child = Command::new("sh")
        .current_dir(dir)
        .arg("-c")
        .arg("umask 022 && exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_oxi-ssl"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{args:?}: {err}"));
    common::finish(child, &format!("{args:?}"))
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|meta| meta.permissions().mode() & 0o777)
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Private keys, their text, shared secrets, and the `-writerand` file are
/// created readable by their owner only, as the oracle creates them; a
/// public key and EC parameters get the process's usual mode, 0644 under
/// the umask 022.
#[cfg(unix)]
#[test]
fn secret_files_are_readable_by_their_owner_only() {
    let dir = folder("modes");
    let lines: &[&[&str]] = &[
        &[
            "genpkey",
            "-algorithm",
            "ML-DSA-44",
            "-pkeyopt",
            SEED,
            "-out",
            "key.pem",
            "-outpubkey",
            "pub.pem",
        ],
        &["pkey", "-in", "key.pem", "-out", "copy.pem"],
        &[
            "pkey", "-in", "key.pem", "-noout", "-text", "-out", "text.txt",
        ],
        &["pkey", "-in", "key.pem", "-pubout", "-out", "public.pem"],
        &[
            "pkeyutl",
            "-encap",
            "-pubin",
            "-inkey",
            "ML-KEM-512.pub",
            "-out",
            "ct.bin",
            "-secret",
            "encap.ss",
        ],
        &[
            "pkeyutl",
            "-decap",
            "-inkey",
            "ML-KEM-512.pem",
            "-in",
            "ML-KEM-512.ct",
            "-secret",
            "decap.ss",
        ],
        &[
            "pkeyutl",
            "-decap",
            "-inkey",
            "ML-KEM-512.pem",
            "-in",
            "ML-KEM-512.ct",
            "-out",
            "decap.out",
        ],
        &["rand", "-writerand", "seed.bin", "1"],
        &[
            "ecparam", "-name", "P-256", "-genkey", "-noout", "-out", "ec.pem",
        ],
        &[
            "ecparam",
            "-name",
            "P-256",
            "-genkey",
            "-out",
            "ec-params.pem",
        ],
        &["ecparam", "-name", "P-256", "-out", "params.pem"],
    ];
    for line in lines {
        let ran = oxi_ssl_umask_022(&dir, line);
        assert_eq!(ran.status.code(), Some(0), "{line:?}: {:?}", ran.stderr);
    }
    let modes: Vec<(&str, u32)> = [
        "key.pem",
        "pub.pem",
        "copy.pem",
        "text.txt",
        "encap.ss",
        "decap.ss",
        "decap.out",
        "seed.bin",
        "ec.pem",
        "ec-params.pem",
        "public.pem",
        "ct.bin",
        "params.pem",
    ]
    .into_iter()
    .map(|name| (name, mode(&dir.join(name))))
    .collect();
    assert_eq!(
        modes,
        [
            ("key.pem", 0o600),
            ("pub.pem", 0o600),
            ("copy.pem", 0o600),
            ("text.txt", 0o600),
            ("encap.ss", 0o600),
            ("decap.ss", 0o600),
            ("decap.out", 0o600),
            ("seed.bin", 0o600),
            ("ec.pem", 0o600),
            ("ec-params.pem", 0o600),
            ("public.pem", 0o644),
            ("ct.bin", 0o644),
            ("params.pem", 0o644),
        ]
    );
}

/// `-writerand -` writes a file named `-`, as the oracle does, while every
/// other output option takes `-` for stdout.
#[test]
fn writerand_takes_a_dash_for_a_file() {
    let dir = folder("writerand");
    let ran = oxi_ssl(
        &dir,
        &["dgst", "-sha256", "-writerand", "-", "msg.txt"],
        Stdio::piped(),
    );
    let written = fs::metadata(dir.join("-")).map(|meta| meta.len()).ok();
    assert_eq!(
        (
            ran.status.code(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
            written
        ),
        (
            Some(0),
            "SHA2-256(msg.txt)= d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592\n"
                .to_string(),
            Some(1024)
        )
    );
    #[cfg(unix)]
    assert_eq!(mode(&dir.join("-")), 0o600);
}

/// Every command says why a write failed and exits 1, into a file and into
/// stdout. `/dev/full` fails every write with ENOSPC; it exists on Linux.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_write_says_so_and_exits_1() {
    let dir = folder("full");
    let full = "/dev/full";
    let into_files: &[(&[&str], &str)] = &[
        (
            &[
                "genpkey",
                "-algorithm",
                "ML-DSA-44",
                "-pkeyopt",
                SEED,
                "-out",
                full,
            ],
            "genpkey: Can't write to \"/dev/full\", No space left on device\n",
        ),
        (
            &[
                "genpkey",
                "-algorithm",
                "ML-DSA-44",
                "-pkeyopt",
                SEED,
                "-outpubkey",
                full,
                "-out",
                "key.pem",
            ],
            "genpkey: Can't write to \"/dev/full\", No space left on device\n",
        ),
        (
            &["pkey", "-in", "ED25519.pem", "-out", full],
            "pkey: Can't write to \"/dev/full\", No space left on device\n",
        ),
        (
            &["dgst", "-sha256", "-out", full, "msg.txt"],
            "dgst: Can't write to \"/dev/full\", No space left on device\n",
        ),
        (
            &["dgst", "-sign", "ED25519.pem", "-out", full, "msg.txt"],
            "dgst: Can't write to \"/dev/full\", No space left on device\n",
        ),
        (
            &["rand", "-hex", "-out", full, "4"],
            "rand: Can't write to \"/dev/full\", No space left on device\n",
        ),
        (
            &[
                "pkeyutl",
                "-sign",
                "-inkey",
                "ED25519.pem",
                "-in",
                "msg.txt",
                "-out",
                full,
            ],
            "pkeyutl: Can't write to \"/dev/full\", No space left on device\n",
        ),
        (
            &[
                "pkeyutl",
                "-decap",
                "-inkey",
                "ML-KEM-512.pem",
                "-in",
                "ML-KEM-512.ct",
                "-secret",
                full,
            ],
            "pkeyutl: Can't write to \"/dev/full\", No space left on device\n",
        ),
        (
            &[
                "pkeyutl",
                "-encap",
                "-pubin",
                "-inkey",
                "ML-KEM-512.pub",
                "-out",
                "ct.bin",
                "-secret",
                full,
            ],
            "pkeyutl: Can't write to \"/dev/full\", No space left on device\n",
        ),
    ];
    let stdout_full = || {
        fs::OpenOptions::new()
            .write(true)
            .open(full)
            .map(Stdio::from)
            .unwrap_or_else(|err| panic!("{full}: {err}"))
    };
    for (line, expected) in into_files {
        let ran = oxi_ssl(&dir, line, Stdio::null());
        assert_eq!(
            (
                ran.status.code(),
                String::from_utf8_lossy(&ran.stderr).into_owned()
            ),
            (Some(1), (*expected).to_string()),
            "{line:?}"
        );
    }
    assert!(
        fs::metadata(dir.join("key.pem")).is_ok(),
        "the private key is still written when its public key cannot be"
    );
    let into_stdout: &[(&[&str], &str)] = &[
        (&["dgst", "-sha256", "msg.txt"], "dgst"),
        (&["rand", "-hex", "4"], "rand"),
        (&["rand", "4"], "rand"),
        (
            &["genpkey", "-algorithm", "ML-DSA-44", "-pkeyopt", SEED],
            "genpkey",
        ),
        (&["pkey", "-in", "ED25519.pem", "-pubout"], "pkey"),
        (
            &[
                "pkeyutl",
                "-sign",
                "-inkey",
                "ED25519.pem",
                "-in",
                "msg.txt",
            ],
            "pkeyutl",
        ),
        (
            &["genpkey", "-algorithm", "ML-DSA-44", "-out", "-"],
            "genpkey",
        ),
    ];
    for (line, command) in into_stdout {
        let ran = oxi_ssl(&dir, line, stdout_full());
        assert_eq!(
            (
                ran.status.code(),
                String::from_utf8_lossy(&ran.stderr).into_owned()
            ),
            (
                Some(1),
                format!("{command}: Can't write to stdout, No space left on device\n")
            ),
            "{line:?}"
        );
    }
}
