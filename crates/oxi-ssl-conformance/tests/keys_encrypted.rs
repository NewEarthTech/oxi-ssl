//! Encrypted PKCS#8 key files against the ones OpenSSL 4.1.1 and 3.5.10
//! wrote (`scripts/key-fixtures.sh encrypted`).
//!
//! Every key the oracle encrypted with `pkcs8 -topk8` or `genpkey
//! -aes-256-cbc`, under every AES-CBC cipher and every PBKDF2 PRF, and under
//! Triple DES and every Camellia and ARIA cipher in CBC mode, decrypts to the
//! oracle's own PrivateKeyInfo for the key (`plain.der`) byte for byte,
//! reads as that key, and writes back byte for byte when encrypted again
//! with the same salt, IV, and iteration count. So does an Ed25519 key
//! under every PBES2 cipher outside CBC and ECB the oracle writes, OFB, CFB,
//! and CTR, AES's CFB8 and CFB1, which it writes as CFB, and AES's key
//! wraps, whose parameters it writes as no DER element (`scripts/
//! key-fixtures.sh modes`). The four files the generator made under
//! schemes oxi-ssl once refused, PBE-SHA1-3DES, scrypt, AES-128-OFB, and
//! HMAC-MD5, read as the Ed25519 key they hold.
//!
//! A key asking for more PBKDF2 iterations than `DecodeOptions::max_iterations`
//! is refused before anything is derived, and none is written above
//! 2^31 - 1. `pbkdf2_at_the_default_limit` times reading a key at the
//! default limit under every PRF, the measurement the default comes from.
//!
//! `encrypted_key_file_speed` times reading the encrypted ML-DSA-65 key and
//! the same key unencrypted, next to `openssl storeutl` reading 200 copies
//! of each file in one process; run it with `cargo test --release -p oxi-ssl-conformance --test
//! keys_encrypted -- --ignored --nocapture`, pinned to one core with
//! `taskset -c <core>`.

#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use std::num::NonZeroU32;

use oxi_ssl::asn1::{OctetString, Writer};
use oxi_ssl::pkcs::pkcs12::EncryptionScheme;
use oxi_ssl::pkcs::{
    DecodeOptions, EncryptedPrivateKeyInfo, Error, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf,
    PrivateKey,
};
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl_conformance::CommandDeadline;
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
                let parameters = info.parameters().expect("PBES2 over a CBC cipher");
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
        // at 1 and 10,000 iterations and as DER, and under the seven CBC
        // ciphers other than AES, and genpkey's ML-DSA-65.
        assert_eq!(files, 10 * 3 + 30 + 3 + 7 + 1, "{version}");
        eprintln!("{version}: {files} encrypted key files decrypt and write back");
    }
}

#[test]
fn schemes_once_refused_now_read() {
    let read_now = ["pbe-sha1-3des", "scrypt", "hmacWithMD5", "aes-128-ofb"];
    for version in VERSIONS {
        let pass = passphrase(version);
        let dir = root(version).join("refused");
        let plain = read(&root(version).join("ED25519").join("plain.der"));
        for name in read_now {
            let path = dir.join(format!("{name}.pem"));
            let key = PrivateKey::from_encrypted_pem(&read(&path), &pass)
                .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            assert!(*key.to_der() == plain, "{} reads", path.display());
        }
        assert_eq!(
            fs::read_dir(&dir).expect("refused/").count(),
            read_now.len()
        );
    }
}

/// Every key the oracle encrypted under a PBES2 cipher outside CBC and ECB
/// decrypts to the oracle's PrivateKeyInfo under the cipher its file is
/// named for, by its own reader and by the encrypted-key reader, and
/// writes back byte for byte when encrypted again with the same salt and
/// IV: OFB, CFB, and CTR over the plaintext with no padding, and the key
/// wraps with the four bytes OpenSSL writes as their parameters. The
/// scrypt files are written again through their encryption scheme.
#[test]
fn keys_under_the_other_modes_write_back() {
    for version in VERSIONS {
        let pass = passphrase(version);
        let dir = vectors_dir()
            .join("oracle")
            .join(version)
            .join("encrypted-modes");
        let plain = read(&dir.join("plain.der"));
        assert_eq!(plain.len(), 48, "{version}: whole semiblocks for KW");
        let mut files = 0;
        for path in encrypted_files(&dir) {
            let stem = path.file_stem().and_then(|s| s.to_str()).expect("a name");
            let (scrypt, name) = match stem.strip_prefix("scrypt-") {
                Some(name) => (true, name),
                None => (false, stem),
            };
            let cipher = Pbes2Cipher::from_name(name)
                .unwrap_or_else(|| panic!("{}: no cipher {name}", path.display()));
            let der = der_of(&path);
            let info = EncryptedPrivateKeyInfo::from_der(&der)
                .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            let again = if scrypt {
                let scheme = EncryptionScheme::from_algorithm(&info.algorithm)
                    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
                let EncryptionScheme::Scrypt(parameters) = &scheme else {
                    panic!("{}: not scrypt", path.display());
                };
                assert_eq!(parameters.cipher, cipher, "{}", path.display());
                EncryptedPrivateKeyInfo::encrypt_with_scheme(&plain, &pass, &scheme)
            } else {
                let parameters = info
                    .parameters()
                    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
                assert_eq!(parameters.cipher, cipher, "{}", path.display());
                assert_eq!(parameters.iv.len(), cipher.iv_len(), "{}", path.display());
                let decrypted = info
                    .decrypt(&pass)
                    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
                assert!(*decrypted == plain, "{} decrypts", path.display());
                EncryptedPrivateKeyInfo::encrypt(&decrypted, &pass, &parameters)
            };
            assert!(again == Ok(der.clone()), "{} writes back", path.display());
            let key = PrivateKey::from_encrypted_pem(&read(&path), &pass)
                .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            assert!(*key.to_der() == plain, "{} reads", path.display());
            assert_eq!(
                PrivateKey::from_encrypted_pem(&read(&path), b"wrong").err(),
                Some(Error::DecryptionFailed),
                "{}",
                path.display()
            );
            files += 1;
        }
        // AES in OFB and CFB, its CFB8 and CFB1, Camellia and ARIA in OFB,
        // CFB, and CTR, AES's six key wraps, and two under scrypt.
        assert_eq!(files, 6 + 2 + 18 + 6 + 2, "{version}");
        eprintln!("{version}: {files} keys under OFB, CFB, CTR, and the key wraps write back");
    }
}

/// PBES2 parameters with a fixed salt and IV, AES-256-CBC, `prf`, and
/// `iterations`.
fn parameters(prf: Pbkdf2Prf, iterations: u32) -> Pbes2Parameters {
    Pbes2Parameters {
        salt: vec![5; 16],
        iterations: NonZeroU32::new(iterations).expect("nonzero"),
        prf,
        cipher: Pbes2Cipher::Aes256Cbc,
        iv: vec![6; 16],
    }
}

/// An EncryptedPrivateKeyInfo with `parameters` around four blocks of zeros,
/// built without deriving the key a real one would take.
fn without_deriving(parameters: &Pbes2Parameters) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        parameters.encode(w);
        w.write(&OctetString::new(&[0; 64]));
    });
    writer.into_vec()
}

/// Reads `der` and its PEM form with `max_iterations`.
fn read_both(der: &[u8], max_iterations: u32) -> [Result<PrivateKey, Error>; 2] {
    let mut options = DecodeOptions::default();
    options.max_iterations = max_iterations;
    let pem = oxi_ssl::pem::encode("ENCRYPTED PRIVATE KEY", der);
    [
        PrivateKey::from_encrypted_der_with(der, b"pass", &options, &mut SystemRng),
        PrivateKey::from_encrypted_pem_with(pem.as_bytes(), b"pass", &options, &mut SystemRng),
    ]
}

#[test]
fn iteration_counts_above_the_limit_are_refused() {
    let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
    let der = EncryptedPrivateKeyInfo::encrypt(
        &key.to_der(),
        b"pass",
        &parameters(Pbkdf2Prf::HMAC_SHA256, 2048),
    )
    .expect("encrypts");
    for read in read_both(&der, 2048) {
        assert_eq!(read.map(|read| read.public_key()), Ok(key.public_key()));
    }
    for read in read_both(&der, 2047) {
        assert_eq!(read.map(drop), Err(Error::TooManyIterations));
    }

    // The default limit: 500,000 iterations are derived, and a wrong
    // ciphertext then fails to decrypt; one more is refused at once.
    let default = DecodeOptions::default().max_iterations;
    assert_eq!(default, 500_000);
    let at_limit = without_deriving(&parameters(Pbkdf2Prf::HMAC_SHA256, default));
    let start = Instant::now();
    let read = PrivateKey::from_encrypted_der(&at_limit, b"pass").map(drop);
    eprintln!(
        "{default} iterations of HMAC-SHA-256 read in {:?}",
        start.elapsed()
    );
    assert_eq!(read, Err(Error::DecryptionFailed));
    let above = without_deriving(&parameters(Pbkdf2Prf::HMAC_SHA256, default + 1));
    assert_eq!(
        PrivateKey::from_encrypted_der(&above, b"pass").map(drop),
        Err(Error::TooManyIterations)
    );
    let info = EncryptedPrivateKeyInfo::from_der(&above).expect("parses");
    assert_eq!(
        info.parameters().map(|p| p.iterations.get()),
        Ok(default + 1)
    );
    assert_eq!(info.decrypt(b"pass"), Err(Error::TooManyIterations));
}

#[test]
fn no_key_is_written_above_2_to_the_31_iterations() {
    let parameters = parameters(Pbkdf2Prf::HMAC_SHA256, 1 << 31);
    let start = Instant::now();
    assert_eq!(
        EncryptedPrivateKeyInfo::encrypt(&[0x30, 0x00], b"pass", &parameters),
        Err(Error::InvalidParameters)
    );
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "refused before deriving"
    );
}

/// Times reading a key file that asks for the default limit's iterations,
/// under each PRF with AES-256, whose 32-byte key takes two PBKDF2 blocks
/// for the PRFs of 28 bytes or fewer: the default is about one second under
/// the slowest.
#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn pbkdf2_at_the_default_limit() {
    let limit = DecodeOptions::default().max_iterations;
    for prf in Pbkdf2Prf::all() {
        let der = without_deriving(&parameters(prf, limit));
        let mut best = Duration::MAX;
        for _ in 0..3 {
            let start = Instant::now();
            let read = PrivateKey::from_encrypted_der(black_box(&der), b"pass").map(drop);
            best = best.min(start.elapsed());
            assert_eq!(read, Err(Error::DecryptionFailed));
        }
        println!("{prf}: {limit} iterations read in {best:?}, the best of 3");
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

/// Microseconds `openssl storeutl -noout` takes per key to read a file of
/// many copies of the key in `pem`, past what it takes for one copy, the
/// median of [`RUNS`] runs: the oracle's cost of decoding the key, without
/// its start-up.
fn oracle_micros_per_key(oracle: &Oracle, pem: &[u8], passin: Option<&str>) -> f64 {
    const COPIES: usize = 200;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("key_speed");
    fs::create_dir_all(&dir).expect("scratch folder");
    let one = dir.join("one.pem");
    let many = dir.join("many.pem");
    fs::write(&one, pem).expect("writes");
    fs::write(&many, pem.repeat(COPIES)).expect("writes");
    let time = |path: &Path| {
        let mut command = Command::new(&oracle.path);
        command.args(["storeutl", "-noout"]);
        if let Some(passin) = passin {
            command.args(["-passin", passin]);
        }
        command.arg(path);
        let start = Instant::now();
        let output = command
            .env("OPENSSL_CONF", "/dev/null")
            .output_in_time()
            .expect("runs");
        assert!(output.status.success());
        start.elapsed().as_secs_f64()
    };
    let mut runs: Vec<f64> = (0..RUNS)
        .map(|_| (time(&many) - time(&one)) * 1e6 / (COPIES - 1) as f64)
        .collect();
    runs.sort_by(f64::total_cmp);
    runs[RUNS / 2]
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn encrypted_key_file_speed() {
    let dir = root("4.1.1").join("ML-DSA-65");
    let pem = read(&dir.join("aes-256-cbc-hmacWithSHA256.pem"));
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
        let encrypted = oracle_micros_per_key(&oracle, &pem, Some(&passin));
        let unencrypted = oracle_micros_per_key(&oracle, &plain_pem, None);
        println!(
            "{}: openssl storeutl, per key decoded: {encrypted:.1} us encrypted, {unencrypted:.1} us unencrypted",
            oracle.version
        );
    }
}
