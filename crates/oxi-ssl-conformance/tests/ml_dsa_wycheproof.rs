//! C2SP Wycheproof tests of ML-DSA (FIPS 204): signing from a seed, signing
//! from an expanded private key, and verification, honoring each test's
//! `result`.
//!
//! A sign test is valid when the key imports, the signature matches byte
//! for byte, and it verifies; it is invalid when the key, a context over
//! 255 bytes, or the call itself is refused. docs/research/pqc-vectors.md
//! describes the files and their flags.

#![forbid(unsafe_code)]

use oxi_ssl::pkey::ml_dsa::{Error, ParameterSet, SigningKey, VerifyingKey};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::kat::{self, Record};

/// A generator that yields one fixed rnd, once.
struct FixedRng(Option<[u8; 32]>);

impl Rng for FixedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        let rnd = self.0.take().expect("signing draws rnd once");
        dest.copy_from_slice(&rnd);
        Ok(())
    }
}

fn load(file: &str) -> Vec<Record> {
    kat::load(file).unwrap_or_else(|err| panic!("{err}"))
}

fn bytes(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: no hex {key}", record.line))
}

/// Whether the test expects success. No ML-DSA test is `acceptable`.
fn valid(record: &Record) -> bool {
    match record.get("result") {
        Some("valid") => true,
        Some("invalid") => false,
        other => panic!("line {}: result {other:?}", record.line),
    }
}

/// Signs as the test says: μ alone for `Internal` tests, otherwise the
/// message under its context (empty if absent), hedged when it gives rnd.
/// Where the test also gives μ, it must equal what the public key computes.
fn sign(key: &SigningKey, record: &Record) -> Result<Vec<u8>, Error> {
    let rnd: Option<[u8; 32]> = record.bytes("rnd").map(|rnd| {
        rnd.try_into()
            .unwrap_or_else(|_| panic!("line {}: rnd is not 32 bytes", record.line))
    });
    let mu: Option<[u8; 64]> = record.bytes("mu").map(|mu| {
        mu.try_into()
            .unwrap_or_else(|_| panic!("line {}: mu is not 64 bytes", record.line))
    });
    let Some(message) = record.bytes("msg") else {
        let mu = mu.unwrap_or_else(|| panic!("line {}: neither msg nor mu", record.line));
        return Ok(key.sign_mu(&mu, &rnd.unwrap_or_default()));
    };
    let context = record.bytes("ctx").unwrap_or_default();
    let signature = match rnd {
        Some(rnd) => key.sign(&message, &context, &mut FixedRng(Some(rnd)))?,
        None => key.sign_deterministic(&message, &context)?,
    };
    if let Some(mu) = mu {
        let computed = key.verifying_key().compute_mu(&message, &context)?;
        assert_eq!(computed, mu, "line {}: mu", record.line);
    }
    Ok(signature)
}

/// Checks a key the test could import: its public key, then the signature
/// and its verification, or a refusal where the test is invalid.
fn check_signature(key: &SigningKey, record: &Record) {
    let line = record.line;
    assert_eq!(
        key.verifying_key().as_bytes(),
        bytes(record, "publicKey"),
        "line {line}"
    );
    match sign(key, record) {
        Ok(signature) => {
            assert!(valid(record), "line {line}: signed an invalid test");
            assert_eq!(signature, bytes(record, "sig"), "line {line}");
            let public = key.verifying_key();
            let verified = match (record.bytes("msg"), record.bytes("mu")) {
                (Some(message), _) => {
                    let context = record.bytes("ctx").unwrap_or_default();
                    public.verify(&message, &context, &signature)
                }
                (None, Some(mu)) => {
                    let mu: [u8; 64] = mu.try_into().expect("checked by sign");
                    public.verify_mu(&mu, &signature)
                }
                (None, None) => unreachable!("sign needs msg or mu"),
            };
            assert_eq!(verified, Ok(()), "line {line}");
        }
        Err(err) => assert!(!valid(record), "line {line}: {err}"),
    }
}

/// Sign tests whose key is the seed ξ. A seed of the wrong length cannot
/// reach [`SigningKey::from_seed`], which takes exactly 32 bytes.
fn sign_seed(set: ParameterSet, file: &str) -> usize {
    let records = load(file);
    for record in &records {
        match <[u8; 32]>::try_from(bytes(record, "privateSeed")) {
            Ok(seed) => check_signature(&SigningKey::from_seed(set, &seed), record),
            Err(_) => assert!(!valid(record), "line {}: seed length", record.line),
        }
    }
    records.len()
}

/// Sign tests whose key is the expanded private key.
fn sign_noseed(set: ParameterSet, file: &str) -> usize {
    let records = load(file);
    for record in &records {
        match SigningKey::from_expanded(set, &bytes(record, "privateKey")) {
            Ok(key) => check_signature(&key, record),
            Err(err) => {
                assert_eq!(err, Error::InvalidPrivateKey, "line {}", record.line);
                assert!(!valid(record), "line {}: {err}", record.line);
            }
        }
    }
    records.len()
}

/// Verify tests: the signature verifies exactly when the test is valid.
fn verify(set: ParameterSet, file: &str) -> usize {
    let records = load(file);
    for record in &records {
        let line = record.line;
        let outcome = VerifyingKey::from_bytes(set, &bytes(record, "publicKey")).and_then(|key| {
            let context = record.bytes("ctx").unwrap_or_default();
            key.verify(&bytes(record, "msg"), &context, &bytes(record, "sig"))
        });
        assert_eq!(outcome.is_ok(), valid(record), "line {line}: {outcome:?}");
    }
    records.len()
}

macro_rules! per_set {
    ($set:expr, $bits:literal, $seed:ident, $noseed:ident, $verify:ident, $counts:expr) => {
        #[test]
        fn $seed() {
            let file = concat!("wycheproof/mldsa_", $bits, "_sign_seed_test.kat");
            assert_eq!(sign_seed($set, file), $counts.0);
        }

        #[test]
        fn $noseed() {
            let file = concat!("wycheproof/mldsa_", $bits, "_sign_noseed_test.kat");
            assert_eq!(sign_noseed($set, file), $counts.1);
        }

        #[test]
        fn $verify() {
            let file = concat!("wycheproof/mldsa_", $bits, "_verify_test.kat");
            assert_eq!(verify($set, file), $counts.2);
        }
    };
}

per_set!(
    ParameterSet::MlDsa44,
    "44",
    sign_seed_ml_dsa_44,
    sign_noseed_ml_dsa_44,
    verify_ml_dsa_44,
    (54, 41, 80)
);
per_set!(
    ParameterSet::MlDsa65,
    "65",
    sign_seed_ml_dsa_65,
    sign_noseed_ml_dsa_65,
    verify_ml_dsa_65,
    (69, 42, 79)
);
per_set!(
    ParameterSet::MlDsa87,
    "87",
    sign_seed_ml_dsa_87,
    sign_noseed_ml_dsa_87,
    verify_ml_dsa_87,
    (69, 42, 81)
);
