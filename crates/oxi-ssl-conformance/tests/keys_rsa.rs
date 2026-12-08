//! RSA and RSA-PSS key files against the ones OpenSSL 4.1.1 and 3.5.10
//! wrote (`scripts/key-fixtures.sh rsa`).
//!
//! For each size, 2048, 3072, and 4096 bits, the `genpkey` key as PKCS#8
//! PEM and DER, its public key as SPKI, and the PKCS#1 forms of `pkey
//! -traditional`, `rsa -traditional -outform DER`, and `rsa
//! -RSAPublicKey_out` read back and write again byte for byte, and every
//! form of one key gives the same key. The RSA-PSS keys keep their
//! parameters: none, the defaults written out, the hash alone, and all
//! three. Three-prime keys are refused.
//!
//! One difference, recorded in docs/research/key-formats.md: 3.5.10's
//! `genpkey -outform DER` writes an RSA key as a bare PKCS#1 RSAPrivateKey,
//! as it writes EC keys in SEC1, so the PKCS#8 reader refuses it and the
//! PKCS#1 reader reads it.
//!
//! `rsa_key_file_speed` times reading the 2048-bit key, and the RSA
//! module's import checks on their own, next to `openssl storeutl` reading
//! 200 copies of the same file in one process; run it with
//! `cargo test --release -p oxi-ssl-conformance --test keys_rsa -- --ignored
//! --nocapture`, pinned to one core with `taskset -c <core>`.

#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::{Error, KeyAlgorithm, PrivateKey, PublicKey, RsaPssParameters};
use oxi_ssl::pkey::rsa;
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];
const SIZES: [usize; 3] = [2048, 3072, 4096];

fn key_dir(version: &str, name: &str) -> PathBuf {
    vectors_dir()
        .join("oracle")
        .join(version)
        .join("keys")
        .join(name)
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Reads a key file with `read`, writes it with `write`, and checks the
/// bytes are the file's.
fn round_trip<K>(
    path: &Path,
    read_key: impl Fn(&[u8]) -> Result<K, Error>,
    write_key: impl Fn(&K) -> Vec<u8>,
) -> K {
    let bytes = read(path);
    let key = read_key(&bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    assert!(
        write_key(&key) == bytes,
        "{} does not write back",
        path.display()
    );
    key
}

fn private_pem(path: &Path) -> PrivateKey {
    round_trip(path, PrivateKey::from_pem, |k| {
        k.to_pem().as_bytes().to_vec()
    })
}

fn private_der(path: &Path) -> PrivateKey {
    round_trip(path, PrivateKey::from_der, |k| k.to_der().to_vec())
}

fn pkcs1_private_pem(path: &Path) -> PrivateKey {
    round_trip(path, PrivateKey::from_pkcs1_pem, |k| {
        k.to_pkcs1_pem().expect("RSA").as_bytes().to_vec()
    })
}

fn pkcs1_private_der(path: &Path) -> PrivateKey {
    round_trip(path, PrivateKey::from_pkcs1_der, |k| {
        k.to_pkcs1_der().expect("RSA").to_vec()
    })
}

fn public_pem(path: &Path) -> PublicKey {
    round_trip(path, PublicKey::from_pem, |k| k.to_pem().into_bytes())
}

fn public_der(path: &Path) -> PublicKey {
    round_trip(path, PublicKey::from_der, PublicKey::to_der)
}

#[test]
fn rsa_key_files_round_trip_byte_for_byte() {
    for version in VERSIONS {
        let mut files = 0;
        for bits in SIZES {
            let dir = key_dir(version, &format!("RSA-{bits}"));
            let private = private_pem(&dir.join("priv.pem"));
            let public = public_pem(&dir.join("pub.pem"));
            let PrivateKey::Rsa(key) = &private else {
                panic!("RSA-{bits}: not an RSA key");
            };
            assert_eq!(key.public_key().bits(), bits);
            assert_eq!(public.algorithm(), KeyAlgorithm::Rsa);
            assert_eq!(private.public_key(), public);

            let traditional = pkcs1_private_pem(&dir.join("priv-pkcs1.pem"));
            let traditional_der = pkcs1_private_der(&dir.join("priv-pkcs1.der"));
            for key in [&traditional, &traditional_der] {
                assert!(key.to_der() == private.to_der(), "RSA-{bits}: one key");
            }
            for (file, read_key) in [
                ("pub-pkcs1.pem", PublicKey::from_pkcs1_pem as fn(&[u8]) -> _),
                ("pub-pkcs1.der", PublicKey::from_pkcs1_der),
            ] {
                let path = dir.join(file);
                let pkcs1 = round_trip(&path, read_key, |k: &PublicKey| {
                    if file.ends_with(".pem") {
                        k.to_pkcs1_pem().expect("RSA").into_bytes()
                    } else {
                        k.to_pkcs1_der().expect("RSA")
                    }
                });
                assert_eq!(pkcs1, public, "{}", path.display());
            }
            files += 6;

            let der_path = dir.join("priv.der");
            let der_key = if version == "3.5.10" {
                let der = read(&der_path);
                assert!(matches!(PrivateKey::from_der(&der), Err(Error::Der(_))));
                pkcs1_private_der(&der_path)
            } else {
                private_der(&der_path)
            };
            assert_eq!(der_key.public_key(), public_der(&dir.join("pub.der")));
            files += 2;
        }
        assert_eq!(files, 24, "{version}");
        eprintln!("{version}: {files} RSA key files round-trip");
    }
}

#[test]
fn rsa_pss_key_files_keep_their_parameters() {
    let sha256 = RsaPssParameters::new(Algorithm::Sha256, Algorithm::Sha256, 32).expect("SHA-2");
    let sha384 = RsaPssParameters::new(Algorithm::Sha384, Algorithm::Sha1, 20).expect("SHA-2");
    let cases = [
        ("", None),
        ("-sha256", Some(sha256)),
        ("-sha384", Some(sha384)),
        ("-sha1", Some(RsaPssParameters::default())),
    ];
    for version in VERSIONS {
        let dir = key_dir(version, "RSA-PSS");
        let mut files = 0;
        for (suffix, expected) in cases {
            let private = private_pem(&dir.join(format!("priv{suffix}.pem")));
            let public = public_pem(&dir.join(format!("pub{suffix}.pem")));
            let PrivateKey::RsaPss { key, parameters } = &private else {
                panic!("priv{suffix}.pem is not an RSA-PSS key");
            };
            assert_eq!((key.public_key().bits(), *parameters), (2048, expected));
            assert_eq!(private.public_key(), public);
            assert!(matches!(private.to_pkcs1_der(), Err(Error::NoOutputFormat)));
            files += 2;
        }
        let private = private_der(&dir.join("priv.der"));
        assert_eq!(private.public_key(), public_der(&dir.join("pub.der")));
        assert_eq!(private.algorithm(), KeyAlgorithm::RsaPss);
        files += 2;
        assert_eq!(files, 10, "{version}");
        eprintln!("{version}: {files} RSA-PSS key files round-trip");
    }
}

#[test]
fn three_prime_keys_are_refused() {
    for version in VERSIONS {
        let dir = key_dir(version, "RSA-2048");
        let pkcs8 = read(&dir.join("priv-3prime.pem"));
        let pkcs1 = read(&dir.join("priv-3prime-pkcs1.pem"));
        let refused = Err(Error::Rsa(rsa::Error::MultiPrime(3)));
        assert_eq!(PrivateKey::from_pem(&pkcs8).map(drop), refused, "{version}");
        assert_eq!(
            PrivateKey::from_pkcs1_pem(&pkcs1).map(drop),
            refused,
            "{version}"
        );
        eprintln!("{version}: 2 three-prime key files refused");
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
fn rsa_key_file_speed() {
    let pem = read(&key_dir("4.1.1", "RSA-2048").join("priv.pem"));
    let oxi = rate(|| {
        black_box(PrivateKey::from_pem(black_box(&pem)).expect("reads"));
    });
    println!(
        "oxi-ssl: read RSA-2048 priv.pem: {:.1} us ({oxi:.0}/s)",
        1e6 / oxi
    );
    let PrivateKey::Rsa(key) = PrivateKey::from_pem(&pem).expect("reads") else {
        panic!("RSA");
    };
    let (n, e, d, p, q) = (
        key.public_key().n(),
        key.public_key().e(),
        key.d(),
        key.p(),
        key.q(),
    );
    let crt = [key.dp(), key.dq(), key.qinv()];
    let import = rate(|| {
        black_box(
            rsa::RsaPrivateKey::from_components(
                &n,
                &e,
                &d,
                &[&p, &q],
                Some([&crt[0], &crt[1], &crt[2]]),
            )
            .expect("imports"),
        );
    });
    println!(
        "oxi-ssl: of which RsaPrivateKey::from_components: {:.1} us ({import:.0}/s)",
        1e6 / import
    );
    for oracle in oracles() {
        let micros = oracle_micros_per_key(&oracle, &pem, None);
        println!(
            "{}: openssl storeutl, per RSA-2048 priv.pem decoded: {micros:.1} us",
            oracle.version
        );
    }
}
