//! NIST ACVP known-answer tests of ML-KEM (FIPS 203): key generation,
//! encapsulation, decapsulation, and the encapsulation- and decapsulation-key
//! checks, through `oxi_ssl::pkey::ml_kem`. docs/research/pqc-vectors.md
//! says which function each record feeds and which fields are metadata.

#![forbid(unsafe_code)]

use oxi_ssl::pkey::ml_kem::{DecapsulationKey, EncapsulationKey, ParameterSet, SEED_LEN};
use oxi_ssl_conformance::kat::{self, Record};

const KEY_GEN: &str = "acvp/ML-KEM-keyGen-FIPS203.kat";
const ENCAP_DECAP: &str = "acvp/ML-KEM-encapDecap-FIPS203.kat";
const ENCAP_DECAP_TR1: &str = "acvp/ML-KEM-encapDecap-FIPS203-tr1.kat";

/// The records of `file` for `set`.
fn records(file: &str, set: ParameterSet) -> Vec<Record> {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    records
        .into_iter()
        .filter(|record| record.get("parameterSet") == Some(set.name()))
        .collect()
}

fn hex(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: no hex field `{key}`", record.line))
}

fn array<const N: usize>(record: &Record, key: &str) -> [u8; N] {
    hex(record, key)
        .try_into()
        .unwrap_or_else(|_| panic!("line {}: `{key}` is not {N} bytes", record.line))
}

/// d ‖ z from a record's `d` and `z`.
fn seed(record: &Record) -> [u8; SEED_LEN] {
    let mut seed = [0u8; SEED_LEN];
    seed[..32].copy_from_slice(&array::<32>(record, "d"));
    seed[32..].copy_from_slice(&array::<32>(record, "z"));
    seed
}

fn test_passed(record: &Record) -> bool {
    match record.get("testPassed") {
        Some("true") => true,
        Some("false") => false,
        other => panic!("line {}: testPassed = {other:?}", record.line),
    }
}

/// ML-KEM.KeyGen_internal(d, z) gives (ek, dk). Returns the records checked.
fn check_key_gen(set: ParameterSet) -> usize {
    let records = records(KEY_GEN, set);
    for record in &records {
        let dk = DecapsulationKey::from_seed(set, &seed(record));
        let at = record.line;
        assert_eq!(
            dk.encapsulation_key().as_bytes(),
            hex(record, "ek"),
            "line {at}: ek"
        );
        assert_eq!(*dk.to_expanded(), hex(record, "dk"), "line {at}: dk");
    }
    records.len()
}

/// Each record of an encapDecap file, by its `function`. Returns the
/// records checked.
fn check_encap_decap(file: &str, set: ParameterSet) -> usize {
    let records = records(file, set);
    for record in &records {
        let at = record.line;
        match record.get("function") {
            Some("encapsulation") => {
                let ek = EncapsulationKey::from_bytes(set, &hex(record, "ek"))
                    .unwrap_or_else(|err| panic!("line {at}: {err}"));
                let (c, k) = ek.encapsulate_internal(&array(record, "m"));
                assert_eq!(c, hex(record, "c"), "line {at}: c");
                assert_eq!(k.as_bytes()[..], hex(record, "k"), "line {at}: k");
            }
            Some("decapsulation") => {
                let dk = match record.get("keyFormat") {
                    Some("seed") => DecapsulationKey::from_seed(set, &seed(record)),
                    None | Some("expanded") => {
                        DecapsulationKey::from_expanded(set, &hex(record, "dk"))
                            .unwrap_or_else(|err| panic!("line {at}: {err}"))
                    }
                    other => panic!("line {at}: keyFormat = {other:?}"),
                };
                let k = dk
                    .decapsulate(&hex(record, "c"))
                    .unwrap_or_else(|err| panic!("line {at}: {err}"));
                assert_eq!(k.as_bytes()[..], hex(record, "k"), "line {at}: k");
            }
            Some("encapsulationKeyCheck") => {
                let accepted = EncapsulationKey::from_bytes(set, &hex(record, "ek")).is_ok();
                assert_eq!(
                    accepted,
                    test_passed(record),
                    "line {at}: {:?}",
                    record.get("reason")
                );
            }
            Some("decapsulationKeyCheck") => {
                let accepted = DecapsulationKey::from_expanded(set, &hex(record, "dk")).is_ok();
                assert_eq!(
                    accepted,
                    test_passed(record),
                    "line {at}: {:?}",
                    record.get("reason")
                );
            }
            other => panic!("line {at}: function = {other:?}"),
        }
    }
    records.len()
}

fn check_every_file(set: ParameterSet) {
    assert_eq!(check_key_gen(set), 25, "{KEY_GEN}");
    assert_eq!(check_encap_decap(ENCAP_DECAP, set), 14, "{ENCAP_DECAP}");
    assert_eq!(
        check_encap_decap(ENCAP_DECAP_TR1, set),
        28,
        "{ENCAP_DECAP_TR1}"
    );
}

#[test]
fn ml_kem_512_passes_every_acvp_record() {
    check_every_file(ParameterSet::MlKem512);
}

#[test]
fn ml_kem_768_passes_every_acvp_record() {
    check_every_file(ParameterSet::MlKem768);
}

#[test]
fn ml_kem_1024_passes_every_acvp_record() {
    check_every_file(ParameterSet::MlKem1024);
}
