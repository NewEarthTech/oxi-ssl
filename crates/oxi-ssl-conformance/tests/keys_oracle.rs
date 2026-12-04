//! Key files oxi-ssl writes, read by each `openssl` oracle from
//! `oracles()`, and the edge cases where the two read differently.
//!
//! `round_trips_through_every_oracle` makes one key of every algorithm,
//! curve, and post-quantum parameter set here, plus a P-256 key with a
//! compressed point and one written without its public key, and writes each
//! as PKCS#8 and SPKI, DER and PEM, and each ML-KEM and ML-DSA key in all
//! six forms. Each oracle reads every file with `pkey`, gives the same
//! public key through `pkey -pubout`, and rewrites the PEM key, and each ML
//! form under its own `output_formats`, to the same bytes.
//!
//! `edge_cases_read_as_recorded` runs the cases of docs/research/
//! key-formats.md where oxi-ssl is stricter than the oracle, and some where
//! both agree, and checks both verdicts.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use oxi_ssl::asn1::{BitString, ObjectIdentifier, Tag, Writer};
use oxi_ssl::pkcs::{
    AlgorithmIdentifier, DecodeOptions, EncodeOptions, KeyAlgorithm, MlKeyFormat, PointFormat,
    PrivateKey, PrivateKeyInfo, PublicKey, SubjectPublicKeyInfo,
};
use oxi_ssl::pkey::ec::{self, Curve};
use oxi_ssl::pkey::{ed448, ed25519, ml_dsa, ml_kem, slh_dsa, x448, x25519};
use oxi_ssl::rand::SystemRng;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .output()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()))
}

/// Runs `openssl` and returns its stdout, panicking unless it succeeds.
fn stdout(oracle: &Oracle, dir: &Path, args: &[&str]) -> Vec<u8> {
    let output = run(oracle, dir, args);
    assert!(
        output.status.success(),
        "{} {args:?} in {}: {}",
        oracle.version,
        dir.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

fn scratch(oracle: &Oracle, test: &str, name: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("keys_oracle")
        .join(format!("{major}.{minor}.{patch}"))
        .join(test)
        .join(name);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// One key of each algorithm, curve, and parameter set, named for its
/// folder, plus two P-256 keys that keep a compressed point and that leave
/// the public key out.
fn keys() -> Vec<(String, PrivateKey)> {
    let mut rng = SystemRng;
    let mut keys: Vec<(String, PrivateKey)> = vec![
        (
            "X25519".into(),
            x25519::PrivateKey::generate(&mut rng).expect("rng").into(),
        ),
        (
            "X448".into(),
            x448::PrivateKey::generate(&mut rng).expect("rng").into(),
        ),
        (
            "ED25519".into(),
            ed25519::SigningKey::generate(&mut rng).expect("rng").into(),
        ),
        (
            "ED448".into(),
            ed448::SigningKey::generate(&mut rng).expect("rng").into(),
        ),
    ];
    for (name, curve) in [
        ("P-256", Curve::P256),
        ("P-384", Curve::P384),
        ("P-521", Curve::P521),
    ] {
        keys.push((
            name.into(),
            ec::PrivateKey::generate(curve, &mut rng)
                .expect("rng")
                .into(),
        ));
    }
    for (name, point_format, public_key_included) in [
        ("P-256-compressed", PointFormat::Compressed, true),
        ("P-256-no-public", PointFormat::Uncompressed, false),
    ] {
        let key = ec::PrivateKey::generate(Curve::P256, &mut rng).expect("rng");
        keys.push((
            name.into(),
            PrivateKey::Ec {
                key,
                point_format,
                public_key_included,
            },
        ));
    }
    for algorithm in KeyAlgorithm::all() {
        let key: PrivateKey = match algorithm {
            KeyAlgorithm::MlKem(set) => ml_kem::DecapsulationKey::generate(set, &mut rng)
                .expect("rng")
                .into(),
            KeyAlgorithm::MlDsa(set) => ml_dsa::SigningKey::generate(set, &mut rng)
                .expect("rng")
                .into(),
            KeyAlgorithm::SlhDsa(set) => slh_dsa::SigningKey::generate(set, &mut rng)
                .expect("rng")
                .into(),
            _ => continue,
        };
        keys.push((algorithm.name().into(), key));
    }
    keys
}

/// The `-provparam` prefix of an ML family, or `None` for other keys.
fn ml_family(algorithm: KeyAlgorithm) -> Option<&'static str> {
    match algorithm {
        KeyAlgorithm::MlKem(_) => Some("ml-kem"),
        KeyAlgorithm::MlDsa(_) => Some("ml-dsa"),
        _ => None,
    }
}

/// Checks one key against one oracle; returns the comparisons made.
fn check_key(oracle: &Oracle, name: &str, key: &PrivateKey) -> usize {
    let dir = scratch(oracle, "round_trips", name);
    let public = key.public_key();
    let public_der = public.to_der();
    write(&dir.join("priv.pem"), key.to_pem().as_bytes());
    write(&dir.join("priv.der"), &key.to_der());
    write(&dir.join("pub.pem"), public.to_pem().as_bytes());
    write(&dir.join("pub.der"), &public_der);
    let mut checked = 0;

    stdout(oracle, &dir, &["pkey", "-in", "priv.pem", "-noout"]);
    let derived = stdout(
        oracle,
        &dir,
        &["pkey", "-in", "priv.pem", "-pubout", "-outform", "DER"],
    );
    assert!(
        derived == public_der,
        "{name}: {} public key from priv.pem",
        oracle.version
    );
    let derived = stdout(
        oracle,
        &dir,
        &[
            "pkey", "-inform", "DER", "-in", "priv.der", "-pubout", "-outform", "DER",
        ],
    );
    assert!(
        derived == public_der,
        "{name}: {} public key from priv.der",
        oracle.version
    );
    for (file, form) in [("pub.pem", "PEM"), ("pub.der", "DER")] {
        let read = stdout(
            oracle,
            &dir,
            &[
                "pkey", "-pubin", "-inform", form, "-in", file, "-outform", "DER",
            ],
        );
        assert!(
            read == public_der,
            "{name}: {} reads {file}",
            oracle.version
        );
    }
    let rewritten = stdout(oracle, &dir, &["pkey", "-in", "priv.pem"]);
    assert!(
        rewritten == key.to_pem().as_bytes(),
        "{name}: {} rewrites priv.pem",
        oracle.version
    );
    checked += 5;

    if let Some(family) = ml_family(key.algorithm()) {
        for format in MlKeyFormat::ALL {
            let mut options = EncodeOptions::default();
            options.output_formats = vec![format];
            let der = key.to_der_with(&options).expect("a new key knows its seed");
            let file = format!("priv-{format}.der");
            write(&dir.join(&file), &der);
            let derived = stdout(
                oracle,
                &dir,
                &[
                    "pkey", "-inform", "DER", "-in", &file, "-pubout", "-outform", "DER",
                ],
            );
            assert!(
                derived == public_der,
                "{name}: {} public key from {file}",
                oracle.version
            );
            let param = format!("{family}.output_formats={format}");
            let rewritten = stdout(
                oracle,
                &dir,
                &[
                    "pkey",
                    "-provparam",
                    &param,
                    "-inform",
                    "DER",
                    "-in",
                    &file,
                    "-outform",
                    "DER",
                ],
            );
            assert!(
                rewritten == *der,
                "{name}: {} rewrites {file}",
                oracle.version
            );
            checked += 2;
        }
    }
    checked
}

#[test]
fn round_trips_through_every_oracle() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let keys = keys();
    assert_eq!(keys.len(), 9 + 18);
    for oracle in &oracles {
        let mut checked = 0;
        let mut files = 0;
        for (name, key) in &keys {
            let post_quantum = ml_family(key.algorithm()).is_some()
                || matches!(key.algorithm(), KeyAlgorithm::SlhDsa(_));
            if post_quantum && !oracle.at_least(3, 5) {
                eprintln!("SKIP: {} has no {name}", oracle.version);
                continue;
            }
            checked += check_key(oracle, name, key);
            files += if ml_family(key.algorithm()).is_some() {
                10
            } else {
                4
            };
        }
        // Five comparisons per key, and two for each of the six forms of
        // the six ML-KEM and ML-DSA keys.
        assert_eq!(checked, 27 * 5 + 6 * 6 * 2, "{}", oracle.version);
        eprintln!(
            "{}: {checked} comparisons over {files} key files written here",
            oracle.version
        );
    }
}

/// A PKCS#8 PrivateKeyInfo v1 around `private_key`.
fn pkcs8(oid: &ObjectIdentifier, parameters: Option<&[u8]>, private_key: &[u8]) -> Vec<u8> {
    let algorithm = AlgorithmIdentifier::new(oid.clone(), parameters).expect("one element");
    let info = PrivateKeyInfo {
        algorithm,
        private_key,
        attributes: None,
        public_key: None,
    };
    info.to_der().to_vec()
}

/// An SPKI of `oid` with no parameters over `bits`.
fn spki(oid: &ObjectIdentifier, bits: BitString<'_>) -> Vec<u8> {
    let algorithm = AlgorithmIdentifier::new(oid.clone(), None).expect("no parameters");
    SubjectPublicKeyInfo {
        algorithm,
        subject_public_key: bits,
    }
    .to_der()
}

/// An ECPrivateKey with `version`, the scalar `d`, and `public` in [1].
fn ec_private_key(version: u64, d: &[u8], public: Option<&[u8]>) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.write(&version);
        w.element(Tag::OCTET_STRING, d);
        if let Some(point) = public {
            w.explicit(1, |w| {
                w.write(&BitString::new(0, point).expect("whole bytes"))
            });
        }
    });
    writer.into_vec()
}

/// The uncompressed point of an EC key, from its SPKI.
fn ec_point(key: &ec::PrivateKey) -> Vec<u8> {
    let der = PublicKey::from(*key.public_key()).to_der();
    let spki = SubjectPublicKeyInfo::from_der(&der).expect("SPKI");
    spki.subject_public_key.as_bytes().to_vec()
}

/// One input both sides read: whether each accepts it.
struct Case {
    name: &'static str,
    der: Vec<u8>,
    public: bool,
    prefer_seed: bool,
    oracle_accepts: bool,
    oxi_accepts: bool,
}

fn fixture(path: &str) -> Vec<u8> {
    let path = vectors_dir().join("oracle/4.1.1/keys").join(path);
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn cases() -> Vec<Case> {
    let mut rng = SystemRng;
    let mut cases = Vec::new();
    let mut case = |name, der, public, prefer_seed, oracle_accepts, oxi_accepts| {
        cases.push(Case {
            name,
            der,
            public,
            prefer_seed,
            oracle_accepts,
            oxi_accepts,
        });
    };

    // ML-KEM-512 seed-priv: 30 bytes of PKCS#8 and SEQUENCE headers, the
    // 64-byte seed d ‖ z, 4 bytes of OCTET STRING header, then dk ending in z.
    let kem = fixture("ML-KEM-512/priv.der");
    let mut bad_z = kem.clone();
    *bad_z.last_mut().expect("not empty") ^= 1;
    case(
        "ML-KEM seed-priv, z differs, prefer_seed=no",
        bad_z,
        false,
        false,
        false,
        false,
    );
    let mut bad_d = kem.clone();
    bad_d[30] ^= 1;
    case(
        "ML-KEM seed-priv, d differs, prefer_seed=no",
        bad_d.clone(),
        false,
        false,
        true,
        true,
    );
    case(
        "ML-KEM seed-priv, d differs",
        bad_d,
        false,
        true,
        false,
        false,
    );
    let mismatch = vectors_dir().join("oracle/4.1.1/errors/input-seed-mismatch.der");
    let mismatch =
        fs::read(&mismatch).unwrap_or_else(|err| panic!("{}: {err}", mismatch.display()));
    case(
        "ML-DSA seed-priv, seed differs, prefer_seed=no",
        mismatch,
        false,
        false,
        true,
        true,
    );
    let mut bad_pair = fixture("ML-DSA-44/priv-oqskeypair.der");
    *bad_pair.last_mut().expect("not empty") ^= 1;
    case(
        "ML-DSA oqskeypair, public half differs",
        bad_pair,
        false,
        true,
        true,
        true,
    );
    let mut kem_z = fixture("ML-KEM-512/priv-priv-only.der");
    *kem_z.last_mut().expect("not empty") ^= 1;
    case(
        "ML-KEM priv-only, z differs",
        kem_z,
        false,
        true,
        true,
        true,
    );
    // priv-only: 24 bytes of PKCS#8 header and 4 of OCTET STRING header,
    // then ŝ. Both sides' import pairwise test catches a changed ŝ.
    let mut s_hat = fixture("ML-KEM-512/priv-priv-only.der");
    s_hat[24 + 4 + 100] ^= 1;
    case(
        "ML-KEM priv-only, ŝ differs",
        s_hat,
        false,
        true,
        false,
        false,
    );
    let mut root = fixture("SLH-DSA-SHA2-128s/priv.der");
    *root.last_mut().expect("not empty") ^= 1;
    case("SLH-DSA PK.root differs", root, false, true, true, false);

    let ec_oid = KeyAlgorithm::Ec.oid();
    let mut curve = Writer::new();
    curve.write(&ObjectIdentifier::from_dotted("1.2.840.10045.3.1.7"));
    let curve = curve.into_vec();
    let key = ec::PrivateKey::generate(Curve::P256, &mut rng).expect("rng");
    let other = ec::PrivateKey::generate(Curve::P256, &mut rng).expect("rng");
    let d = key.to_bytes();
    let d = d.as_bytes();
    let point = ec_point(&key);
    let ec_case = |version, d: &[u8], public: Option<&[u8]>| {
        pkcs8(&ec_oid, Some(&curve), &ec_private_key(version, d, public))
    };
    case(
        "EC, no public key",
        ec_case(1, d, None),
        false,
        true,
        true,
        true,
    );
    let wrong = ec_point(&other);
    case(
        "EC, another key's public key",
        ec_case(1, d, Some(&wrong)),
        false,
        true,
        true,
        false,
    );
    let order = oxi_ssl_conformance::hex(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    )
    .expect("hex");
    case(
        "EC, d = n",
        ec_case(1, &order, None),
        false,
        true,
        true,
        false,
    );
    case(
        "EC, ECPrivateKey version 0",
        ec_case(0, d, Some(&point)),
        false,
        true,
        true,
        false,
    );

    let seed = [7u8; 32];
    let ed25519_oid = KeyAlgorithm::Ed25519.oid();
    let mut inner = Writer::new();
    inner.element(Tag::OCTET_STRING, &seed);
    let mut trailing = inner.into_vec();
    trailing.extend_from_slice(&[0x05, 0x00]);
    let trailing = pkcs8(&ed25519_oid, None, &trailing);
    case(
        "Ed25519, bytes after the inner OCTET STRING",
        trailing,
        false,
        true,
        true,
        false,
    );
    // The smallest y with no x on the curve, as oxi-ssl's decoder decides.
    let y = (2u8..)
        .map(|y| {
            let mut bytes = [0u8; 32];
            bytes[0] = y;
            bytes
        })
        .find(|bytes| ed25519::VerifyingKey::from_bytes(bytes).is_err())
        .expect("half of all y have no x");
    let not_a_point = spki(&ed25519_oid, BitString::new(0, &y).expect("bits"));
    case(
        "Ed25519 SPKI, not a point",
        not_a_point,
        true,
        true,
        true,
        false,
    );
    let mut x25519 = [9u8; 32];
    x25519[31] = 0x40;
    let unused = spki(
        &KeyAlgorithm::X25519.oid(),
        BitString::new(1, &x25519).expect("bits"),
    );
    case(
        "X25519 SPKI, one unused bit",
        unused,
        true,
        true,
        true,
        false,
    );
    cases
}

#[test]
fn edge_cases_read_as_recorded() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let cases = cases();
    for case in &cases {
        let mut options = DecodeOptions::default();
        options.prefer_seed = case.prefer_seed;
        let oxi = if case.public {
            PublicKey::from_der(&case.der).is_ok()
        } else {
            PrivateKey::from_der_with(&case.der, &options, &mut SystemRng).is_ok()
        };
        assert_eq!(oxi, case.oxi_accepts, "oxi-ssl: {}", case.name);
    }
    for oracle in oracles.iter().filter(|oracle| oracle.at_least(3, 5)) {
        let dir = scratch(oracle, "edge_cases", "all");
        for (index, case) in cases.iter().enumerate() {
            let file = format!("case-{index}.der");
            write(&dir.join(&file), &case.der);
            let mut args = vec!["pkey", "-inform", "DER", "-in", &file, "-noout"];
            if case.public {
                args.push("-pubin");
            }
            if !case.prefer_seed {
                args.extend(["-provparam", "ml-kem.prefer_seed=no"]);
                args.extend(["-provparam", "ml-dsa.prefer_seed=no"]);
            }
            let accepted = run(oracle, &dir, &args).status.success();
            assert_eq!(
                accepted, case.oracle_accepts,
                "{}: {}",
                oracle.version, case.name
            );
        }
        eprintln!(
            "{}: {} edge cases read as recorded",
            oracle.version,
            cases.len()
        );
    }

    // A key read without its public key is written back without it, by
    // both sides.
    let case = cases
        .iter()
        .find(|case| case.name == "EC, no public key")
        .expect("case");
    let key = PrivateKey::from_der(&case.der).expect("accepted");
    assert_eq!(*key.to_der(), case.der);
    for oracle in &oracles {
        let dir = scratch(oracle, "edge_cases", "all");
        write(&dir.join("no-public.der"), &case.der);
        let pem = stdout(
            oracle,
            &dir,
            &["pkey", "-inform", "DER", "-in", "no-public.der"],
        );
        assert!(pem == key.to_pem().as_bytes(), "{}", oracle.version);
    }
}
