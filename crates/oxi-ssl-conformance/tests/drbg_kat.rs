//! Known-answer tests for CTR_DRBG with AES-256 and the derivation function:
//! the NIST ACVP ctrDRBG sets of both revisions, filtered to that mode.
//!
//! Each record instantiates, then runs its `otherInput` steps in order. A
//! `reSeed` step reseeds with its entropy and additional input. A `generate`
//! step generates `returnedBitsLen` bits with its additional input; with
//! prediction resistance it first reseeds with its entropy and additional
//! input and then generates without additional input (SP 800-90A §9.3.1).
//! The output of the last generate step is the record's `returnedBits`.

#![forbid(unsafe_code)]

use oxi_ssl::rand::{CtrDrbg, EntropySource, Error};
use oxi_ssl_conformance::kat::{self, Record};

/// An entropy source that always fails: the vectors supply every entropy
/// input, so a DRBG that reached for its source would fail the test.
struct NoSource;

impl EntropySource for NoSource {
    fn fill_entropy(&mut self, _dest: &mut [u8]) -> Result<(), Error> {
        Err(Error::EntropyUnavailable)
    }
}

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn flag(record: &Record, name: &str) -> bool {
    match record.get(name) {
        Some("true") => true,
        Some("false") => false,
        other => panic!("line {}: {name} = {other:?}", record.line),
    }
}

/// Run one record and return the output of its last generate step.
fn run(record: &Record) -> Vec<u8> {
    let line = record.line;
    let prediction_resistance = flag(record, "predResistance");
    let mut drbg = CtrDrbg::instantiate(
        NoSource,
        &field(record, "entropyInput"),
        &field(record, "nonce"),
        &field(record, "persoString"),
    )
    .unwrap_or_else(|err| panic!("line {line}: instantiate: {err}"));
    let bits = record
        .number("returnedBitsLen")
        .and_then(|bits| usize::try_from(bits).ok())
        .unwrap_or_else(|| panic!("line {line}: returnedBitsLen"));
    let mut out = vec![0u8; bits / 8];

    let mut generates = 0;
    for step in 0.. {
        let Some(intended_use) = record.get(&format!("otherInput.{step}.intendedUse")) else {
            break;
        };
        let additional = field(record, &format!("otherInput.{step}.additionalInput"));
        let entropy = field(record, &format!("otherInput.{step}.entropyInput"));
        let result = match intended_use {
            "reSeed" => drbg.reseed_with_entropy(&entropy, &additional),
            "generate" if prediction_resistance => {
                generates += 1;
                drbg.reseed_with_entropy(&entropy, &additional)
                    .and_then(|()| drbg.generate(&mut out, &[]))
            }
            "generate" => {
                generates += 1;
                drbg.generate(&mut out, &additional)
            }
            other => panic!("line {line}: intendedUse {other}"),
        };
        result.unwrap_or_else(|err| panic!("line {line}: step {step}: {err}"));
    }
    assert_eq!(generates, 2, "line {line}: generate steps");
    out
}

/// Check every record of `file` and that it holds `expected_records`.
fn check_file(file: &str, expected_records: usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in &records {
        assert_eq!(record.get("mode"), Some("AES-256"), "line {}", record.line);
        assert!(flag(record, "derFunc"), "line {}", record.line);
        assert_eq!(
            run(record),
            field(record, "returnedBits"),
            "line {}: tcId {:?}",
            record.line,
            record.get("tcId")
        );
        checked += 1;
    }
    assert_eq!(checked, expected_records, "{file}");
}

/// ctrDRBG revision 1.0: 15 records with and 15 without prediction
/// resistance, each returning 4096 bits.
#[test]
fn acvp_ctr_drbg_1_0_aes256_df() {
    check_file("acvp/ctr-drbg-1.0-aes256-df.kat", 30);
}

/// ctrDRBG revision SP800-90Ar1: 30 records with and 30 without prediction
/// resistance, returning 128 or 256 bits.
#[test]
fn acvp_ctr_drbg_sp800_90ar1_aes256_df() {
    check_file("acvp/ctr-drbg-sp800-90ar1-aes256-df.kat", 60);
}
