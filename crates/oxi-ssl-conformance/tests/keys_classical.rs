//! PKCS#8 and SubjectPublicKeyInfo for X25519, X448, Ed25519, Ed448, and EC
//! on P-256, P-384, and P-521, against the key files OpenSSL 4.1.1 and
//! 3.5.10 wrote (`scripts/key-fixtures.sh`).
//!
//! Each key from `genpkey` and its public key from `pkey -pubout`, as DER
//! and as PEM, reads back and writes again byte for byte, and the private
//! key gives the public key the oracle wrote. The P-256 keys the oracle
//! rewrote with compressed and hybrid points keep their point form. Keys
//! with explicit curve parameters are refused.
//!
//! One exception, recorded in docs/research/key-formats.md: 3.5.10's
//! `genpkey -outform DER` writes an EC key as a bare SEC1 ECPrivateKey, not
//! as PKCS#8, and the PKCS#8 reader refuses it.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::pkcs::{Error, KeyAlgorithm, PointFormat, PrivateKey, PublicKey};
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// The folders `scripts/key-fixtures.sh` writes, and their algorithms.
const KEYS: [(&str, KeyAlgorithm); 7] = [
    ("X25519", KeyAlgorithm::X25519),
    ("X448", KeyAlgorithm::X448),
    ("ED25519", KeyAlgorithm::Ed25519),
    ("ED448", KeyAlgorithm::Ed448),
    ("P-256", KeyAlgorithm::Ec),
    ("P-384", KeyAlgorithm::Ec),
    ("P-521", KeyAlgorithm::Ec),
];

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

/// Reads a public key file and checks it writes back the same.
fn public_round_trip(path: &Path) -> PublicKey {
    let bytes = read(path);
    let (key, written) = if path.extension().is_some_and(|ext| ext == "pem") {
        let key = PublicKey::from_pem(&bytes);
        let key = key.unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let pem = key.to_pem().into_bytes();
        (key, pem)
    } else {
        let key = PublicKey::from_der(&bytes);
        let key = key.unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let der = key.to_der();
        (key, der)
    };
    assert!(written == bytes, "{} does not write back", path.display());
    key
}

/// Reads a private key file and checks it writes back the same.
fn private_round_trip(path: &Path) -> PrivateKey {
    let bytes = read(path);
    let (key, written) = if path.extension().is_some_and(|ext| ext == "pem") {
        let key = PrivateKey::from_pem(&bytes);
        let key = key.unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let pem = key.to_pem().as_bytes().to_vec();
        (key, pem)
    } else {
        let key = PrivateKey::from_der(&bytes);
        let key = key.unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let der = key.to_der().to_vec();
        (key, der)
    };
    assert!(written == bytes, "{} does not write back", path.display());
    key
}

/// Whether `der` is a bare SEC1 ECPrivateKey: a SEQUENCE that starts with
/// INTEGER 1 and an OCTET STRING, where PKCS#8 has INTEGER 0 and a SEQUENCE.
fn is_sec1(der: &[u8]) -> bool {
    let header = if der.get(1).is_some_and(|len| len & 0x80 != 0) {
        2 + usize::from(der[1] & 0x7f)
    } else {
        2
    };
    der.get(header..header + 4) == Some(&[0x02, 0x01, 0x01, 0x04])
}

#[test]
fn classical_key_files_round_trip_byte_for_byte() {
    for version in VERSIONS {
        let (mut files, mut sec1) = (0, 0);
        for (name, algorithm) in KEYS {
            let dir = key_dir(version, name);
            let public_pem = public_round_trip(&dir.join("pub.pem"));
            let public_der = public_round_trip(&dir.join("pub.der"));
            let private_pem = private_round_trip(&dir.join("priv.pem"));
            assert_eq!(private_pem.algorithm(), algorithm, "{name}");
            assert_eq!(public_pem.algorithm(), algorithm, "{name}");
            assert_eq!(private_pem.public_key(), public_pem, "{name}");
            files += 3;

            let der_path = dir.join("priv.der");
            let der = read(&der_path);
            if version == "3.5.10" && algorithm == KeyAlgorithm::Ec {
                assert!(is_sec1(&der), "{}", der_path.display());
                assert!(matches!(PrivateKey::from_der(&der), Err(Error::Der(_))));
                sec1 += 1;
            } else {
                let private_der = private_round_trip(&der_path);
                assert_eq!(private_der.public_key(), public_der, "{name}");
                files += 1;
            }
        }
        let expected_sec1 = if version == "3.5.10" { 3 } else { 0 };
        assert_eq!((files + sec1, sec1), (7 * 4, expected_sec1), "{version}");
        eprintln!(
            "{version}: {files} classical key files round-trip, {sec1} SEC1 DER keys refused"
        );
    }
}

#[test]
fn point_forms_are_kept() {
    for version in VERSIONS {
        let dir = key_dir(version, "P-256");
        let mut files = 0;
        let PrivateKey::Ec { key: plain, .. } =
            PrivateKey::from_pem(&read(&dir.join("priv.pem"))).expect("priv.pem")
        else {
            panic!("not an EC key");
        };
        for (form, expected) in [
            ("compressed", PointFormat::Compressed),
            ("hybrid", PointFormat::Hybrid),
        ] {
            let private = private_round_trip(&dir.join(format!("priv-{form}.pem")));
            let public = public_round_trip(&dir.join(format!("pub-{form}.pem")));
            let PrivateKey::Ec {
                key,
                point_format,
                public_key_included,
            } = &private
            else {
                panic!("not an EC key");
            };
            assert_eq!((*point_format, *public_key_included), (expected, true));
            assert_eq!(
                key.to_bytes().as_bytes(),
                plain.to_bytes().as_bytes(),
                "the same scalar"
            );
            assert!(
                matches!(public, PublicKey::Ec { point_format, .. } if point_format == expected)
            );
            assert_eq!(private.public_key(), public);
            files += 2;
        }
        assert_eq!(files, 4, "{version}");
        eprintln!("{version}: {files} compressed and hybrid P-256 key files round-trip");
    }
}

#[test]
fn explicit_curve_parameters_are_refused() {
    for version in VERSIONS {
        let dir = key_dir(version, "P-256");
        let private = read(&dir.join("priv-explicit.der"));
        let public = read(&dir.join("pub-explicit.der"));
        assert!(matches!(
            PublicKey::from_der(&public),
            Err(Error::ExplicitParameters)
        ));
        if version == "3.5.10" {
            assert!(is_sec1(&private));
            assert!(matches!(PrivateKey::from_der(&private), Err(Error::Der(_))));
        } else {
            assert!(matches!(
                PrivateKey::from_der(&private),
                Err(Error::ExplicitParameters)
            ));
        }
        eprintln!("{version}: 2 explicit-parameter key files refused");
    }
}
