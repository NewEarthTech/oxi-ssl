//! `oxi-ssl list`'s algorithm tables against the `openssl` oracles.
//!
//! Each table is the oracle's, line for line and in its order, without the
//! entries for what no oxi-ssl library implements, which `list.rs` names
//! for each table. Against a 4.1 oracle, the parity target, every table
//! must match that way; older oracles list other algorithms and are
//! skipped.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use oxi_ssl_conformance::oracles;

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
            .status()
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

/// An empty configuration file, so that no configuration changes what the
/// oracle lists.
fn no_config() -> &'static Path {
    static FILE: OnceLock<PathBuf> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli_list.cnf");
        std::fs::write(&path, b"").unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        path
    })
}

/// The stdout of `binary list ARGS`, which must succeed.
fn list(binary: &Path, args: &[&str]) -> String {
    let output = Command::new(binary)
        .arg("list")
        .args(args)
        .env("OPENSSL_CONF", no_config())
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    assert!(
        output.status.success(),
        "{} list {args:?}",
        binary.display()
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The ids of one `  { ids } @ default` line, or the names of a legacy
/// `  alias => NAME` line.
fn ids(line: &str) -> Vec<&str> {
    let line = line.trim().trim_end_matches(" @ default");
    let line = line.trim_start_matches("{ ").trim_end_matches(" }");
    line.split([',', ' ', '='])
        .filter(|id| !id.is_empty() && *id != ">")
        .collect()
}

/// Ciphers no oxi-ssl library implements: SM4, the legacy provider's,
/// single DES and DESX, the CMS Triple DES key wrap, the stitched
/// AES-CBC-HMAC ciphers, and NULL.
fn cipher_missing(id: &str) -> bool {
    let id = id.to_ascii_uppercase();
    [
        "SM4", "BF", "BLOWFISH", "CAST", "IDEA", "RC2", "RC4", "SEED", "DESX",
    ]
    .iter()
    .any(|family| id.starts_with(family))
        || [
            "DES", "DES-CBC", "DES-CFB", "DES-CFB1", "DES-CFB8", "DES-ECB", "DES-OFB", "NULL",
        ]
        .contains(&id.as_str())
        || id.starts_with("DES3-WRAP")
        || id == "ID-SMIME-ALG-CMS3DESWRAP"
        || id.contains("CBC-HMAC")
}

/// What a table leaves out of the oracle's, by an id of the entry.
fn missing(table: &str, id: &str) -> bool {
    match table {
        "-cipher-algorithms" => cipher_missing(id),
        "-signature-algorithms" => {
            id == "DSA"
                || id.starts_with("DSA-")
                || ["SM2", "RSA-SM3", "HMAC", "SIPHASH", "POLY1305", "CMAC"].contains(&id)
        }
        "-kem-algorithms" => {
            ["EC", "X25519", "X448", "X448MLKEM1024", "curveSM2MLKEM768"].contains(&id)
        }
        "-key-exchange-algorithms" => ["TLS1-PRF", "HKDF", "SCRYPT"].contains(&id),
        "-digest-algorithms" => id == "SM3",
        _ => false,
    }
}

/// The oracle's table with the entries oxi-ssl leaves out removed. The
/// digest table's legacy section is left out whole.
fn expected(table: &str, oracle: &str) -> String {
    let oracle = if table == "-digest-algorithms" {
        oracle.find("Provided:").map_or(oracle, |at| &oracle[at..])
    } else {
        oracle
    };
    oracle
        .lines()
        .filter(|line| !line.starts_with("  ") || !ids(line).iter().any(|id| missing(table, id)))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// The TLS groups oxi-ssl runs: none of brainpool and SM2, and in TLS 1.3
/// none of FFDHE.
fn expected_groups(oracle: &str, tls12: bool) -> String {
    let kept: Vec<&str> = oracle
        .trim_end()
        .split(':')
        .filter(|group| {
            !group.starts_with("brainpool")
                && !group.starts_with("curveSM2")
                && (tls12 || !group.starts_with("ffdhe"))
        })
        .collect();
    format!("{}\n", kept.join(":"))
}

#[test]
fn every_table_is_the_oracles_without_what_oxi_ssl_leaves_out() {
    let targets: Vec<_> = oracles()
        .into_iter()
        .filter(|oracle| oracle.at_least(4, 1))
        .collect();
    if targets.is_empty() {
        eprintln!("SKIP list tables: no 4.1 oracle (set OXI_SSL_ORACLES)");
        return;
    }
    for oracle in &targets {
        for table in [
            "-digest-algorithms",
            "-kdf-algorithms",
            "-mac-algorithms",
            "-cipher-algorithms",
            "-signature-algorithms",
            "-key-exchange-algorithms",
            "-kem-algorithms",
        ] {
            let theirs = list(&oracle.path, &[table]);
            assert_eq!(
                list(oxi_ssl(), &[table]),
                expected(table, &theirs),
                "{table} against {}",
                oracle.version
            );
        }
        for (args, tls12) in [
            (&["-tls-groups"][..], false),
            (&["-all-tls-groups"], false),
            (&["-tls-groups", "-tls1_2"], true),
            (&["-all-tls-groups", "-tls1_2"], true),
            (&["-all-tls-groups", "-tls1_3"], false),
        ] {
            let theirs = list(&oracle.path, args);
            assert_eq!(
                list(oxi_ssl(), args),
                expected_groups(&theirs, tls12),
                "{args:?} against {}",
                oracle.version
            );
        }
        println!("list tables: {} matches", oracle.version);
    }
}
