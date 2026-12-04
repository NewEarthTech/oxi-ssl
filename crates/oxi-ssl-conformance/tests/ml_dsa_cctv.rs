//! C2SP CCTV accumulated tests of ML-DSA (FIPS 204).
//!
//! Each run draws seeds from one SHAKE128 stream, generates a key pair from
//! each, signs the empty message with the empty context deterministically,
//! checks that the signature verifies, and absorbs the public key and the
//! signature into a second SHAKE128 instance, whose first 32 bytes are the
//! recorded hash (C2SP/CCTV `ML-DSA/accumulated/README.md`). The runs of
//! 100 and 10,000 iterations are checked; the 60,000,000-iteration runs are
//! skipped as too slow for a test.
//!
//! The field-arithmetic accumulated test exercises internal functions and is
//! a unit test of `oxi_ssl_pkey::ml_dsa`.

#![forbid(unsafe_code)]

use oxi_ssl::hash::{Shake128, Xof, XofReader};
use oxi_ssl::pkey::ml_dsa::{ParameterSet, SigningKey};
use oxi_ssl_conformance::kat;

/// The longest run this test checks.
const MAX_ITERATIONS: u64 = 10_000;

/// The accumulated hash of `iterations` key pairs and signatures.
fn accumulate(set: ParameterSet, iterations: u64) -> [u8; 32] {
    let mut source_xof = Shake128::default();
    let mut source = source_xof.reader();
    let mut accumulator = Shake128::default();
    for _ in 0..iterations {
        let mut seed = [0u8; 32];
        source.read(&mut seed);
        let key = SigningKey::from_seed(set, &seed);
        let public = key.verifying_key();
        accumulator.update(public.as_bytes());
        let signature = key
            .sign_deterministic(b"", b"")
            .expect("an empty context is allowed");
        assert_eq!(public.verify(b"", b"", &signature), Ok(()));
        accumulator.update(&signature);
    }
    let mut hash = [0u8; 32];
    accumulator.reader().read(&mut hash);
    hash
}

/// Checks every run of `set` up to [`MAX_ITERATIONS`]; returns how many.
fn accumulated(set: ParameterSet) -> usize {
    let records = kat::load("cctv/ML-DSA-accumulated.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in &records {
        if record.get("parameterSet") != Some(set.name()) {
            continue;
        }
        let iterations = record.number("iterations").expect("iterations");
        if iterations > MAX_ITERATIONS {
            eprintln!(
                "SKIP {} accumulated over {iterations} iterations: too slow for a test",
                set.name()
            );
            continue;
        }
        let expected = record.bytes("hash").expect("hash");
        let actual = accumulate(set, iterations);
        assert_eq!(actual[..], expected[..], "{} over {iterations}", set.name());
        checked += 1;
    }
    checked
}

#[test]
fn accumulated_ml_dsa_44() {
    assert_eq!(accumulated(ParameterSet::MlDsa44), 2);
}

#[test]
fn accumulated_ml_dsa_65() {
    assert_eq!(accumulated(ParameterSet::MlDsa65), 2);
}

#[test]
fn accumulated_ml_dsa_87() {
    assert_eq!(accumulated(ParameterSet::MlDsa87), 2);
}
