//! Known-answer tests for CTR_DRBG with AES-256 and the derivation function.
//!
//! The NIST ACVP ctrDRBG sets of both revisions drive the deterministic
//! functions. Each record instantiates with its inputs, then runs its
//! `otherInput` steps in order. A `reSeed` step reseeds with its entropy and
//! additional input. A `generate` step generates `returnedBitsLen` bits with
//! its additional input; with prediction resistance it first reseeds with its
//! entropy and additional input and then generates without additional input
//! (SP 800-90A §9.3.1). The output of the last generate step is the record's
//! `returnedBits`. Every ACVP record has 48-byte entropy inputs and nonces,
//! which `CtrDrbg::new` and `reseed` never draw.
//!
//! The NIST CAVP DRBG sets drive the path production uses: `CtrDrbg::new`,
//! `reseed`, and prediction resistance draw their entropy from a
//! [`ScriptedSource`] that hands out the record's inputs in the order and at
//! the lengths the DRBG asks for them (32 bytes of entropy input and a 16-byte
//! nonce in one request, then 32 bytes per reseed). Half the records have an
//! empty personalization string and empty additional inputs.
//!
//! Every NIST record asks for a whole number of AES blocks. The records in
//! `reference/` ask for other lengths too. An independent CTR_DRBG in Python
//! wrote them, after reproducing the CAVP records; each lists what the source
//! hands out and the steps to run, and every generate step's output is
//! checked.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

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

/// An entropy source that hands out a record's entropy inputs in order. Each
/// request must ask for exactly the next input's length, and the DRBG must
/// draw every input by the end of the record.
struct ScriptedSource {
    line: usize,
    inputs: VecDeque<Vec<u8>>,
}

impl ScriptedSource {
    fn new(line: usize, inputs: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            line,
            inputs: inputs.into_iter().collect(),
        }
    }

    fn assert_drawn(&self) {
        assert!(
            self.inputs.is_empty(),
            "line {}: {} entropy inputs never drawn",
            self.line,
            self.inputs.len()
        );
    }
}

impl EntropySource for ScriptedSource {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let line = self.line;
        let input = self
            .inputs
            .pop_front()
            .unwrap_or_else(|| panic!("line {line}: drew more entropy than the record holds"));
        assert_eq!(
            dest.len(),
            input.len(),
            "line {line}: entropy request length"
        );
        dest.copy_from_slice(&input);
        Ok(())
    }
}

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

/// The field `name`, a length in bits, in bytes.
fn bytes_of_bits(record: &Record, name: &str) -> usize {
    record
        .number(name)
        .and_then(|bits| usize::try_from(bits / 8).ok())
        .unwrap_or_else(|| panic!("line {}: {name}", record.line))
}

fn flag(record: &Record, name: &str) -> bool {
    match record.get(name) {
        Some("true") => true,
        Some("false") => false,
        other => panic!("line {}: {name} = {other:?}", record.line),
    }
}

/// Run one ACVP record and return the output of its last generate step.
fn run_acvp(record: &Record) -> Vec<u8> {
    let line = record.line;
    let prediction_resistance = flag(record, "predResistance");
    let mut drbg = CtrDrbg::instantiate(
        NoSource,
        &field(record, "entropyInput"),
        &field(record, "nonce"),
        &field(record, "persoString"),
    )
    .unwrap_or_else(|err| panic!("line {line}: instantiate: {err}"));
    let mut out = vec![0u8; bytes_of_bits(record, "returnedBitsLen")];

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

/// Check every ACVP record of `file` and that it holds `expected_records`.
fn check_acvp_file(file: &str, expected_records: usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in &records {
        assert_eq!(record.get("mode"), Some("AES-256"), "line {}", record.line);
        assert!(flag(record, "derFunc"), "line {}", record.line);
        assert_eq!(
            run_acvp(record),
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
    check_acvp_file("acvp/ctr-drbg-1.0-aes256-df.kat", 30);
}

/// ctrDRBG revision SP800-90Ar1: 30 records with and 30 without prediction
/// resistance, returning 128 or 256 bits.
#[test]
fn acvp_ctr_drbg_sp800_90ar1_aes256_df() {
    check_acvp_file("acvp/ctr-drbg-sp800-90ar1-aes256-df.kat", 60);
}

/// Run one CAVP record through `CtrDrbg::new` and return the output of its
/// second generate call. With prediction resistance, each generate call
/// reseeds from the source with the call's additional input. Without it, the
/// record reseeds once from the source with `AdditionalInputReseed` before
/// the two generate calls.
fn run_cavp(record: &Record) -> Vec<u8> {
    let line = record.line;
    let prediction_resistance = match record.get("PredictionResistance") {
        Some("True") => true,
        Some("False") => false,
        other => panic!("line {line}: PredictionResistance = {other:?}"),
    };
    let mut seed = field(record, "EntropyInput");
    seed.extend(field(record, "Nonce"));
    let reseeds = if prediction_resistance {
        vec![
            field(record, "EntropyInputPR.0"),
            field(record, "EntropyInputPR.1"),
        ]
    } else {
        vec![field(record, "EntropyInputReseed")]
    };
    let mut source = ScriptedSource::new(line, [seed].into_iter().chain(reseeds));
    let mut out = vec![0u8; bytes_of_bits(record, "ReturnedBitsLen")];

    let mut drbg = CtrDrbg::new(&mut source, &field(record, "PersonalizationString"))
        .unwrap_or_else(|err| panic!("line {line}: new: {err}"));
    if prediction_resistance {
        drbg.set_prediction_resistance(true);
    } else {
        drbg.reseed(&field(record, "AdditionalInputReseed"))
            .unwrap_or_else(|err| panic!("line {line}: reseed: {err}"));
    }
    for call in 0..2 {
        drbg.generate(&mut out, &field(record, &format!("AdditionalInput.{call}")))
            .unwrap_or_else(|err| panic!("line {line}: generate {call}: {err}"));
    }
    drop(drbg);
    source.assert_drawn();
    out
}

/// Check every CAVP record of `file` and that it holds `expected_records`.
fn check_cavp_file(file: &str, expected_records: usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in &records {
        assert_eq!(
            record.get("section"),
            Some("AES-256 use df"),
            "line {}",
            record.line
        );
        assert_eq!(
            run_cavp(record),
            field(record, "ReturnedBits"),
            "line {}: COUNT {:?}",
            record.line,
            record.get("COUNT")
        );
        checked += 1;
    }
    assert_eq!(checked, expected_records, "{file}");
}

/// CAVP with prediction resistance: 240 records, each instantiating from the
/// source and generating 512 bits twice, reseeding from the source each time.
#[test]
fn cavp_ctr_drbg_prediction_resistance_aes256_df() {
    check_cavp_file("cavp/ctr-drbg-pr-true-aes256-df.kat", 240);
}

/// CAVP without prediction resistance: 240 records, each instantiating from
/// the source, reseeding from it once, and generating 512 bits twice.
#[test]
fn cavp_ctr_drbg_reseed_aes256_df() {
    check_cavp_file("cavp/ctr-drbg-pr-false-aes256-df.kat", 240);
}

/// Run one reference record through `CtrDrbg::new` and its steps, checking
/// the output of every generate step. Returns the number of generate steps.
fn run_reference(record: &Record) -> usize {
    let line = record.line;
    let mut inputs = Vec::new();
    while record.get(&format!("source.{}", inputs.len())).is_some() {
        inputs.push(field(record, &format!("source.{}", inputs.len())));
    }
    let mut source = ScriptedSource::new(line, inputs);
    let mut drbg = CtrDrbg::new(&mut source, &field(record, "persoString"))
        .unwrap_or_else(|err| panic!("line {line}: new: {err}"));
    drbg.set_prediction_resistance(flag(record, "predResistance"));

    let mut generates = 0;
    for step in 0.. {
        let Some(op) = record.get(&format!("step.{step}.op")) else {
            break;
        };
        let additional = field(record, &format!("step.{step}.additionalInput"));
        let result = match op {
            "generate" => {
                let expected = field(record, &format!("step.{step}.returnedBits"));
                let mut out = vec![0u8; expected.len()];
                drbg.generate(&mut out, &additional)
                    .unwrap_or_else(|err| panic!("line {line}: step {step}: {err}"));
                assert_eq!(out, expected, "line {line}: step {step}");
                generates += 1;
                Ok(())
            }
            "reseed" => drbg.reseed(&additional),
            "reseedWithEntropy" => {
                let entropy = field(record, &format!("step.{step}.entropyInput"));
                drbg.reseed_with_entropy(&entropy, &additional)
            }
            other => panic!("line {line}: step {step}: op {other}"),
        };
        result.unwrap_or_else(|err| panic!("line {line}: step {step}: {err}"));
    }
    drop(drbg);
    source.assert_drawn();
    generates
}

/// The independent reference's records (scripts/vectors/ctr-drbg-reference.py):
/// 3 records and 15 generate steps, 13 of which ask for a length that is not
/// a whole number of blocks, on paths from `new` without personalization,
/// `reseed` without additional input, 39- and 40-byte entropy inputs, and
/// prediction resistance from the source.
#[test]
fn reference_ctr_drbg_odd_lengths_aes256_df() {
    let file = "reference/ctr-drbg-aes256-df.kat";
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let generates: usize = records.iter().map(run_reference).sum();
    assert_eq!((records.len(), generates), (3, 15), "{file}");
}
