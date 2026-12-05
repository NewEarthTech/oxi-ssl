//! Encrypted PKCS#8 key files against the ones OpenSSL 4.1.1 and 3.5.10
//! wrote (`scripts/key-fixtures.sh encrypted`).
//!
//! Every key the oracle encrypted with `pkcs8 -topk8` or `genpkey
//! -aes-256-cbc`, under every AES-CBC cipher and every PBKDF2 PRF, decrypts
//! to the oracle's own PrivateKeyInfo for the key (`plain.der`) byte for
//! byte, reads as that key, and writes back byte for byte when encrypted
//! again with the same salt, IV, and iteration count. The keys under
//! schemes oxi-ssl does not read are refused with
//! `Error::UnsupportedEncryption`.
//!
//! `encrypted_key_file_speed` times reading the encrypted ML-DSA-65 key;
//! run it with `cargo test --release -p oxi-ssl-conformance --test
//! keys_encrypted -- --ignored --nocapture`, pinned to one core with
//! `taskset -c <core>`.

#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use oxi_ssl::pkcs::{EncryptedPrivateKeyInfo, Error, Pbes2Cipher, Pbkdf2Prf, PrivateKey};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

fn root(version: &str) -> PathBuf {
    vectors_dir()
        .join("oracle")
        .join(version)
        .join("encrypted-keys")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn passphrase(version: &str) -> Vec<u8> {
    read(&root(version).join("passphrase.txt"))
}

/// The DER of an encrypted key file: the `ENCRYPTED PRIVATE KEY` block of
/// a PEM file, or the file itself.
fn der_of(path: &Path) -> Vec<u8> {
    let bytes = read(path);
    if path.extension().is_some_and(|ext| ext == "pem") {
        let pem = oxi_ssl::pem::decode_labeled(&bytes, "ENCRYPTED PRIVATE KEY")
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        pem.contents().to_vec()
    } else {
        bytes
    }
}

/// The encrypted files of one key's folder, in a fixed order.
fn encrypted_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            path.file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| stem != "plain")
        })
        .collect();
    files.sort();
    files
}

/// The cipher and PRF a fixture's name gives, such as
/// `aes-192-cbc-hmacWithSHA512-224.pem`; the other fixtures use OpenSSL's
/// defaults, AES-256-CBC and HMAC-SHA-256.
fn named_scheme(path: &Path) -> (Pbes2Cipher, Pbkdf2Prf) {
    let stem = path.file_stem().and_then(|s| s.to_str()).expect("a name");
    Pbes2Cipher::ALL
        .into_iter()
        .find_map(|cipher| {
            let prefix = format!("{}-", cipher.name().to_ascii_lowercase());
            let prf = Pbkdf2Prf::from_name(stem.strip_prefix(&prefix)?)?;
            Some((cipher, prf))
        })
        .unwrap_or((Pbes2Cipher::Aes256Cbc, Pbkdf2Prf::HMAC_SHA256))
}

#[test]
fn encrypted_key_files_decrypt_to_the_oracle_plaintext() {
    for version in VERSIONS {
        let pass = passphrase(version);
        let mut files = 0;
        let mut folders: Vec<PathBuf> = fs::read_dir(root(version))
            .expect("encrypted-keys/")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.is_dir() && !path.ends_with("refused"))
            .collect();
        folders.sort();
        assert_eq!(folders.len(), 10, "{version}");
        for dir in folders {
            let plain = read(&dir.join("plain.der"));
            for path in encrypted_files(&dir) {
                let der = der_of(&path);
                let info = EncryptedPrivateKeyInfo::from_der(&der)
                    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
                let parameters = info.parameters().expect("PBES2 with AES-CBC");
                assert_eq!(
                    (parameters.cipher, parameters.prf),
                    named_scheme(&path),
                    "{}",
                    path.display()
                );
                let decrypted = info
                    .decrypt(&pass)
                    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
                assert!(*decrypted == plain, "{} decrypts", path.display());
                let again = EncryptedPrivateKeyInfo::encrypt(&decrypted, &pass, &parameters);
                assert!(again == Ok(der.clone()), "{} writes back", path.display());

                let key = if path.extension().is_some_and(|ext| ext == "pem") {
                    PrivateKey::from_encrypted_pem(&read(&path), &pass)
                } else {
                    PrivateKey::from_encrypted_der(&der, &pass)
                };
                let key = key.unwrap_or_else(|err| panic!("{}: {err}", path.display()));
                assert!(*key.to_der() == plain, "{} reads", path.display());
                files += 1;
            }
        }
        // Ten keys under three ciphers, 30 more PRFs for ED25519, ED25519
        // at 1 and 10,000 iterations and as DER, and genpkey's ML-DSA-65.
        assert_eq!(files, 10 * 3 + 30 + 3 + 1, "{version}");
        eprintln!("{version}: {files} encrypted key files decrypt and write back");
    }
}

#[test]
fn schemes_oxi_ssl_lacks_are_refused() {
    let names = [
        "aes-128-ofb",
        "camellia-256-cbc",
        "des-ede3-cbc",
        "hmacWithMD5",
        "pbe-sha1-3des",
        "scrypt",
    ];
    for version in VERSIONS {
        let pass = passphrase(version);
        let dir = root(version).join("refused");
        for name in names {
            let path = dir.join(format!("{name}.pem"));
            let read_key = PrivateKey::from_encrypted_pem(&read(&path), &pass).map(drop);
            assert_eq!(
                read_key,
                Err(Error::UnsupportedEncryption),
                "{}",
                path.display()
            );
            let der = der_of(&path);
            let info = EncryptedPrivateKeyInfo::from_der(&der).expect("the container parses");
            assert_eq!(info.parameters(), Err(Error::UnsupportedEncryption));
        }
        assert_eq!(fs::read_dir(&dir).expect("refused/").count(), names.len());
        eprintln!("{version}: {} encrypted key files refused", names.len());
    }
}

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);

/// Operations per second of `operation`, the median of [`RUNS`] runs.
fn rate(mut operation: impl FnMut()) -> f64 {
    let mut runs: Vec<f64> = (0..RUNS)
        .map(|_| {
            let start = Instant::now();
            let mut calls = 0u64;
            while start.elapsed() < RUN_TIME {
                operation();
                calls += 1;
            }
            calls as f64 / start.elapsed().as_secs_f64()
        })
        .collect();
    runs.sort_by(f64::total_cmp);
    runs[RUNS / 2]
}

/// Microseconds per `openssl pkey -noout` run on `path`, the median of
/// [`RUNS`] batches of 100 processes.
fn oracle_micros(oracle: &Oracle, path: &Path, passin: Option<&str>) -> f64 {
    let mut runs: Vec<f64> = (0..RUNS)
        .map(|_| {
            let count = 100;
            let start = Instant::now();
            for _ in 0..count {
                let mut command = Command::new(&oracle.path);
                command.args(["pkey", "-noout", "-in"]).arg(path);
                if let Some(passin) = passin {
                    command.args(["-passin", passin]);
                }
                let status = command
                    .env("OPENSSL_CONF", "/dev/null")
                    .status()
                    .expect("runs");
                assert!(status.success());
            }
            start.elapsed().as_secs_f64() * 1e6 / f64::from(count)
        })
        .collect();
    runs.sort_by(f64::total_cmp);
    runs[RUNS / 2]
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn encrypted_key_file_speed() {
    let dir = root("4.1.1").join("ML-DSA-65");
    let path = dir.join("aes-256-cbc-hmacWithSHA256.pem");
    let pem = read(&path);
    let pass = passphrase("4.1.1");
    let oxi = rate(|| {
        black_box(PrivateKey::from_encrypted_pem(black_box(&pem), &pass).expect("reads"));
    });
    println!(
        "oxi-ssl: read encrypted ML-DSA-65 (2,048 PBKDF2-HMAC-SHA-256 iterations): {:.1} us ({oxi:.0}/s)",
        1e6 / oxi
    );
    let plain_pem = read(&dir.join("plain.pem"));
    let plain = rate(|| {
        black_box(PrivateKey::from_pem(black_box(&plain_pem)).expect("reads"));
    });
    println!(
        "oxi-ssl: read the same key unencrypted: {:.1} us ({plain:.0}/s)",
        1e6 / plain
    );
    let passin = format!("pass:{}", String::from_utf8_lossy(&pass));
    for oracle in oracles() {
        let encrypted = oracle_micros(&oracle, &path, Some(&passin));
        let unencrypted = oracle_micros(&oracle, &dir.join("plain.pem"), None);
        println!(
            "{}: openssl pkey -noout: {encrypted:.0} us per process encrypted, {unencrypted:.0} us unencrypted, {:.0} us apart",
            oracle.version,
            encrypted - unencrypted
        );
    }
}
