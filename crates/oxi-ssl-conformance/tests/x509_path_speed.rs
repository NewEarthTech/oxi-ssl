//! Single-core timings of path validation: a three-certificate ML-DSA-65
//! chain and a three-certificate ECDSA P-256 chain, each verified against
//! the system trust store (`/etc/ssl/certs/ca-certificates.crt`) with the
//! chain's root added.
//!
//! Run with `cargo test --release -p oxi-ssl-conformance --test
//! x509_path_speed -- --ignored --nocapture`, pinned to one core with
//! `taskset -c <core>`. Each line is the median of five one-second runs. A
//! verification builds the path (name lookups in the store, each candidate
//! issuer's key decoded and the signature checked) and validates it (the
//! two signatures, which path building already checked, are checked again).

#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::asn1::DateTime;
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey};
use oxi_ssl::pkey::{ec, ml_dsa};
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder, Extension,
    KeyUsage, Name, TrustStore, Validity, VerifyOptions, verify,
};

const RUNS: usize = 5;
const RUN_TIME: Duration = Duration::from_secs(1);

fn run(mut operation: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < RUN_TIME {
        operation();
        calls += 1;
    }
    calls as f64 / start.elapsed().as_secs_f64()
}

fn report(label: &str, mut operation: impl FnMut()) {
    let mut runs: Vec<f64> = (0..RUNS).map(|_| run(&mut operation)).collect();
    runs.sort_by(f64::total_cmp);
    let median = runs[RUNS / 2];
    println!(
        "{label}: median {:.1} us ({median:.0}/s), range {:.0} to {:.0}/s",
        1e6 / median,
        runs[0],
        runs[RUNS - 1]
    );
}

fn name(common_name: &str) -> Name {
    Name::from_attributes([(
        attribute::COMMON_NAME,
        AttributeValue::Utf8(common_name.into()),
    )])
}

/// Root, intermediate, and leaf, each signed by the one before.
fn chain(keys: &[PrivateKey; 3], algorithm: Algorithm) -> [Certificate; 3] {
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let names = [
        name("speed root"),
        name("speed intermediate"),
        name("speed leaf"),
    ];
    let issue = |index: usize, issuer: usize| {
        let ca = index < 2;
        let usage = if ca {
            KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN
        } else {
            KeyUsage::DIGITAL_SIGNATURE
        };
        CertificateBuilder::new(
            u64::try_from(index + 1).expect("serial").into(),
            names[issuer].clone(),
            validity,
            names[index].clone(),
            &keys[index].public_key(),
        )
        .extension(Extension::from_value(
            true,
            &BasicConstraints {
                ca,
                path_len_constraint: None,
            },
        ))
        .extension(Extension::from_value(
            true,
            &KeyUsage::new(usage).expect("usage"),
        ))
        .sign_deterministic(&keys[issuer], algorithm)
        .expect("sign")
    };
    [issue(0, 0), issue(1, 0), issue(2, 1)]
}

fn ml_dsa_keys() -> [PrivateKey; 3] {
    [1u8, 2, 3].map(|seed| {
        PrivateKey::from(ml_dsa::SigningKey::from_seed(
            ml_dsa::ParameterSet::MlDsa65,
            &[seed; 32],
        ))
    })
}

fn p256_keys() -> [PrivateKey; 3] {
    [1u8, 2, 3].map(|seed| {
        let mut scalar = [seed; 32];
        scalar[0] = 0;
        PrivateKey::from(ec::PrivateKey::from_bytes(ec::Curve::P256, &scalar).expect("scalar"))
    })
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn path_validation_speed() {
    let bundle = fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default();
    let mut system = TrustStore::new();
    let anchors = system.add_pem(&bundle).expect("trust store");
    println!("system trust store: {anchors} anchors");
    let options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("date"));
    let ml_dsa = Algorithm::for_key(KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa65), None)
        .expect("ML-DSA-65");
    let p256 = Algorithm::for_key(KeyAlgorithm::Ec, Some(Digest::Sha256)).expect("P-256");
    for (label, keys, algorithm) in [
        ("ML-DSA-65", ml_dsa_keys(), ml_dsa),
        ("ECDSA P-256 SHA-256", p256_keys(), p256),
    ] {
        let [root, intermediate, leaf] = chain(&keys, algorithm);
        let mut store = system.clone();
        store.add(root.clone());
        let intermediates = [intermediate.clone()];
        verify(&leaf, &intermediates, &store, &options).expect("chain verifies");
        report(
            &format!(
                "{label}: verify a 3-certificate chain, {} anchors",
                store.len()
            ),
            || {
                black_box(verify(black_box(&leaf), &intermediates, &store, &options).is_ok());
            },
        );
        let leaf_key = intermediate.public_key().expect("key");
        let intermediate_key = root.public_key().expect("key");
        report(&format!("{label}: the two signature checks alone"), || {
            black_box(leaf.verify_signature(black_box(&leaf_key)).is_ok());
            black_box(
                intermediate
                    .verify_signature(black_box(&intermediate_key))
                    .is_ok(),
            );
        });
    }
    report(&format!("load the system store, {anchors} anchors"), || {
        let mut store = TrustStore::new();
        black_box(store.add_pem(black_box(&bundle)).is_ok());
    });
}
