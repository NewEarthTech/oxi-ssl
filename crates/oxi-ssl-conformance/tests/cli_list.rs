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
use std::process::Command;
use std::sync::OnceLock;

use oxi_ssl_conformance::{BUILD_DEADLINE, CommandDeadline, oracles};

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
            .status_within(BUILD_DEADLINE)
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
        .output_in_time()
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
/// single DES and DESX. The stitched AES-CBC-HMAC names are listed, as
/// names CMAC and KRB5KDF take (ADR 0013).
fn cipher_missing(id: &str) -> bool {
    let id = id.to_ascii_uppercase();
    [
        "SM4", "BF", "BLOWFISH", "CAST", "IDEA", "RC2", "RC4", "SEED", "DESX",
    ]
    .iter()
    .any(|family| id.starts_with(family))
        || [
            "DES", "DES-CBC", "DES-CFB", "DES-CFB1", "DES-CFB8", "DES-ECB", "DES-OFB",
        ]
        .contains(&id.as_str())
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
        "-asymcipher-algorithms" => id == "SM2",
        "-key-managers" => {
            id == "DSA"
                || [
                    "SM2",
                    "curveSM2",
                    "HKDF",
                    "TLS1-PRF",
                    "SCRYPT",
                    "CMAC",
                    "HMAC",
                    "SIPHASH",
                    "POLY1305",
                    "X25519MLKEM768",
                    "X448MLKEM1024",
                    "SecP256r1MLKEM768",
                    "SecP384r1MLKEM1024",
                    "curveSM2MLKEM768",
                ]
                .contains(&id)
        }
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

/// The TLS groups oxi-ssl runs: none of brainpool and SM2.
fn expected_groups(oracle: &str) -> String {
    let kept: Vec<&str> = oracle
        .trim_end()
        .split(':')
        .filter(|group| !group.starts_with("brainpool") && !group.starts_with("curveSM2"))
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
        for args in [
            &["-tls-groups"][..],
            &["-all-tls-groups"],
            &["-tls-groups", "-tls1_2"],
            &["-all-tls-groups", "-tls1_2"],
            &["-all-tls-groups", "-tls1_3"],
        ] {
            let theirs = list(&oracle.path, args);
            assert_eq!(
                list(oxi_ssl(), args),
                expected_groups(&theirs),
                "{args:?} against {}",
                oracle.version
            );
        }
        println!("list tables: {} matches", oracle.version);
    }
}

/// The TLS signature schemes oxi-ssl runs: none of ECDSA and RSA under
/// SHA-224 and SHA-1, brainpool, DSA and SM2.
fn expected_tls_signatures(oracle: &str) -> String {
    let kept: Vec<&str> = oracle
        .trim_end()
        .split(':')
        .filter(|scheme| {
            !scheme.starts_with("ecdsa_brainpool")
                && !scheme.starts_with("dsa_")
                && ![
                    "ecdsa_sha224",
                    "ecdsa_sha1",
                    "rsa_pkcs1_sha224",
                    "rsa_pkcs1_sha1",
                    "sm2sig_sm3",
                ]
                .contains(scheme)
        })
        .collect();
    format!("{}\n", kept.join(":"))
}

/// The oracle's object listing with the identifiers it prints without
/// their last arc whole: dstu4145be's and the ten DSTU curves'.
fn expected_objects(oracle: &str) -> String {
    oracle
        .lines()
        .map(|line| {
            let whole = if line.starts_with("dstu4145be = ") {
                line.strip_suffix('.').map(|line| format!("{line}.1"))
            } else {
                line.strip_prefix("uacurve")
                    .and_then(|rest| rest.split_once(' '))
                    .and_then(|(curve, _)| Some(format!("{}.{curve}", line.strip_suffix('.')?)))
            };
            format!("{}\n", whole.unwrap_or_else(|| line.to_string()))
        })
        .collect()
}

/// The oracle's `-all-algorithms` without what oxi-ssl leaves out: the
/// digests' legacy section, each table's entries as [`missing`] names
/// them, the key managers of what no oxi-ssl library implements, and the
/// encoders, decoders and store loaders (ADR 0012).
fn expected_all(oracle: &str) -> String {
    let mut kept = Vec::new();
    for section in oracle.trim_end().split("\n\n") {
        let (heading, body) = section.split_once('\n').unwrap_or((section, ""));
        let table = match heading {
            "Digests:" => "-digest-algorithms",
            "Symmetric Ciphers:" => "-cipher-algorithms",
            "Provided KDFs and PDFs:" => "-kdf-algorithms",
            "Provided MACs:" => "-mac-algorithms",
            "Provided Asymmetric Encryption:" => "-asymcipher-algorithms",
            "Provided Key Exchange:" => "-key-exchange-algorithms",
            "Provided Signatures:" => "-signature-algorithms",
            "Provided Key encapsulation:" => "-kem-algorithms",
            "Provided Key managers:" => "-key-managers",
            _ => continue,
        };
        let mut out = format!("{heading}\n");
        if table == "-key-managers" {
            let lines: Vec<&str> = body.lines().collect();
            for block in lines.chunks(3) {
                let names = block
                    .last()
                    .map_or("", |line| line.trim_start_matches("    IDs: "));
                if !ids(names).iter().any(|id| missing(table, id)) {
                    out.extend(block.iter().map(|line| format!("{line}\n")));
                }
            }
        } else {
            let body = match body.split_once(" Provided:\n") {
                Some((_, provided)) if table == "-digest-algorithms" => {
                    out.push_str(" Provided:\n");
                    provided
                }
                _ => body,
            };
            out.push_str(&expected(table, body));
        }
        kept.push(out);
    }
    kept.join("\n")
}

/// Each `  ...` entry of a `-verbose` table with the settable parameters
/// listed under it.
fn settable(listing: &str) -> Vec<(String, Vec<String>)> {
    let mut entries: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_settable = false;
    for line in listing.lines() {
        if line.starts_with("  ") && !line.starts_with("   ") {
            entries.push((line.to_string(), Vec::new()));
            in_settable = false;
        } else if line.starts_with("    ") && !line.starts_with("     ") {
            in_settable = line == "    settable operation parameters:";
        } else if line.starts_with("      ")
            && in_settable
            && let Some((_, params)) = entries.last_mut()
        {
            params.push(line.trim().to_string());
        }
    }
    entries
}

#[test]
fn every_other_list_is_the_oracles_without_what_oxi_ssl_leaves_out() {
    let targets: Vec<_> = oracles()
        .into_iter()
        .filter(|oracle| oracle.at_least(4, 1))
        .collect();
    if targets.is_empty() {
        eprintln!("SKIP other lists: no 4.1 oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let without = |listing: String, gone: fn(&str) -> bool| -> String {
        listing
            .lines()
            .filter(|name| !gone(name))
            .map(|name| format!("{name}\n"))
            .collect()
    };
    for oracle in &targets {
        let theirs = |args: &[&str]| list(&oracle.path, args);
        let ours = |args: &[&str]| list(oxi_ssl(), args);
        let version = &oracle.version;
        assert_eq!(
            ours(&["-1", "-cipher-commands"]),
            without(theirs(&["-1", "-cipher-commands"]), |name| name
                .starts_with("sm4")),
            "-cipher-commands against {version}"
        );
        assert_eq!(
            ours(&["-1", "-digest-commands"]),
            without(theirs(&["-1", "-digest-commands"]), |name| name == "sm3"),
            "-digest-commands against {version}"
        );
        let table = "-asymcipher-algorithms";
        assert_eq!(
            ours(&[table]),
            expected(table, &theirs(&[table])),
            "{table} against {version}"
        );
        assert_eq!(
            ours(&["-tls-signature-algorithms"]),
            expected_tls_signatures(&theirs(&["-tls-signature-algorithms"])),
            "-tls-signature-algorithms against {version}"
        );
        assert_eq!(
            ours(&["-objects"]),
            expected_objects(&theirs(&["-objects"])),
            "-objects against {version}"
        );
        assert_eq!(
            ours(&["-all-algorithms"]),
            expected_all(&theirs(&["-all-algorithms"])),
            "-all-algorithms against {version}"
        );
        println!("other lists: {version} matches");
    }
}

/// Under `-verbose`, each MAC and KDF lists the parameters its `-macopt`
/// or `-kdfopt` takes, each as the oracle describes it. The oracle also
/// lists HKDF's and TLS13-KDF's `mode` as a number, which oxi-ssl reads
/// as a name only, and the parameters an algorithm can be asked for.
#[test]
fn verbose_lists_the_parameters_each_mac_and_kdf_takes() {
    let targets: Vec<_> = oracles()
        .into_iter()
        .filter(|oracle| oracle.at_least(4, 1))
        .collect();
    if targets.is_empty() {
        eprintln!("SKIP list -verbose: no 4.1 oracle (set OXI_SSL_ORACLES)");
        return;
    }
    for oracle in &targets {
        for table in ["-mac-algorithms", "-kdf-algorithms"] {
            let theirs = settable(&list(&oracle.path, &["-verbose", table]));
            let ours = settable(&list(oxi_ssl(), &["-verbose", table]));
            assert_eq!(ours.len(), theirs.len(), "{table}");
            for ((entry, params), (their_entry, their_params)) in ours.iter().zip(&theirs) {
                assert_eq!(entry, their_entry, "{table}");
                let mut params = params.clone();
                params.sort_unstable();
                let mut their_params: Vec<String> = their_params
                    .iter()
                    .filter(|param| {
                        *param != "mode: integer (max 4 bytes large)"
                            || !entry.contains("HKDF") && !entry.contains("TLS13-KDF")
                    })
                    .cloned()
                    .collect();
                their_params.sort_unstable();
                assert_eq!(params, their_params, "{entry} against {}", oracle.version);
            }
        }
        println!("list -verbose: {} matches", oracle.version);
    }
}
