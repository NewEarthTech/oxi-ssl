//! C2SP Wycheproof tests of ML-KEM (FIPS 203) through
//! `oxi_ssl::pkey::ml_kem`, honoring each test's `result`: a `valid` test
//! must produce the expected values and an `invalid` one must be rejected by
//! the length or input check its comment names. docs/research/pqc-vectors.md
//! describes each file.

#![forbid(unsafe_code)]

use oxi_ssl::pkey::ml_kem::{DecapsulationKey, EncapsulationKey, ParameterSet, SEED_LEN};
use oxi_ssl_conformance::kat::{self, Record};

fn load(file: &str) -> Vec<Record> {
    kat::load(file).unwrap_or_else(|err| panic!("{err}"))
}

fn hex(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: no hex field `{key}`", record.line))
}

/// Whether the test is `valid`. No kept test is `acceptable`.
fn valid(record: &Record) -> bool {
    match record.get("result") {
        Some("valid") => true,
        Some("invalid") => false,
        other => panic!("line {}: result = {other:?}", record.line),
    }
}

/// The digits of `set`'s name, as the file names spell them.
fn size(set: ParameterSet) -> &'static str {
    set.name().trim_start_matches("ML-KEM-")
}

/// MLKEMTest: KeyGen_internal on a seed, then Decaps of a ciphertext. A
/// seed of the wrong length cannot become the 64-byte seed `from_seed`
/// takes; a ciphertext of the wrong length must make `decapsulate` fail.
fn check_decaps_from_seed(set: ParameterSet) -> usize {
    let records = load(&format!("wycheproof/mlkem_{}_test.kat", size(set)));
    for record in &records {
        let at = record.line;
        let Ok(seed) = <[u8; SEED_LEN]>::try_from(hex(record, "seed")) else {
            assert!(
                !valid(record),
                "line {at}: valid test with a short or long seed"
            );
            continue;
        };
        let dk = DecapsulationKey::from_seed(set, &seed);
        if let Some(ek) = record.bytes("ek") {
            assert_eq!(dk.encapsulation_key().as_bytes(), ek, "line {at}: ek");
        }
        match dk.decapsulate(&hex(record, "c")) {
            Ok(k) if valid(record) => {
                assert_eq!(k.as_bytes()[..], hex(record, "K"), "line {at}: K")
            }
            Ok(_) => panic!("line {at}: invalid test accepted"),
            Err(err) => assert!(!valid(record), "line {at}: valid test rejected: {err}"),
        }
    }
    records.len()
}

/// MLKEMEncapsTest: the encapsulation key check, then Encaps_internal.
fn check_encaps(set: ParameterSet) -> usize {
    let records = load(&format!("wycheproof/mlkem_{}_encaps_test.kat", size(set)));
    for record in &records {
        let at = record.line;
        match EncapsulationKey::from_bytes(set, &hex(record, "ek")) {
            Ok(ek) if valid(record) => {
                let m: [u8; 32] = hex(record, "m")
                    .try_into()
                    .unwrap_or_else(|_| panic!("line {at}: m is not 32 bytes"));
                let (c, k) = ek.encapsulate_internal(&m);
                assert_eq!(c, hex(record, "c"), "line {at}: c");
                assert_eq!(k.as_bytes()[..], hex(record, "K"), "line {at}: K");
            }
            Ok(_) => panic!("line {at}: invalid key accepted"),
            Err(err) => assert!(!valid(record), "line {at}: valid key rejected: {err}"),
        }
    }
    records.len()
}

/// MLKEMKeyGen: KeyGen_internal on a seed gives ek and dk.
fn check_key_gen(set: ParameterSet) -> usize {
    let records = load(&format!(
        "wycheproof/mlkem_{}_keygen_seed_test.kat",
        size(set)
    ));
    for record in &records {
        let at = record.line;
        assert!(valid(record), "line {at}: an invalid key-generation test");
        let seed: [u8; SEED_LEN] = hex(record, "seed")
            .try_into()
            .unwrap_or_else(|_| panic!("line {at}: seed is not 64 bytes"));
        let dk = DecapsulationKey::from_seed(set, &seed);
        assert_eq!(
            dk.encapsulation_key().as_bytes(),
            hex(record, "ek"),
            "line {at}: ek"
        );
        assert_eq!(*dk.to_expanded(), hex(record, "dk"), "line {at}: dk");
    }
    records.len()
}

/// MLKEMDecapsValidationTest: the decapsulation input check on an expanded
/// key and a ciphertext, then Decaps.
fn check_decaps_from_expanded(set: ParameterSet) -> usize {
    let records = load(&format!(
        "wycheproof/mlkem_{}_semi_expanded_decaps_test.kat",
        size(set)
    ));
    for record in &records {
        let at = record.line;
        let result = DecapsulationKey::from_expanded(set, &hex(record, "dk"))
            .and_then(|dk| dk.decapsulate(&hex(record, "c")));
        match result {
            Ok(k) if valid(record) => {
                assert_eq!(k.as_bytes()[..], hex(record, "K"), "line {at}: K")
            }
            Ok(_) => panic!("line {at}: invalid test accepted"),
            Err(err) => assert!(!valid(record), "line {at}: valid test rejected: {err}"),
        }
    }
    records.len()
}

fn check_every_file(set: ParameterSet) {
    assert_eq!(check_decaps_from_seed(set), 27, "mlkem_*_test.kat");
    assert_eq!(check_encaps(set), 19, "mlkem_*_encaps_test.kat");
    assert_eq!(check_key_gen(set), 2, "mlkem_*_keygen_seed_test.kat");
    assert_eq!(
        check_decaps_from_expanded(set),
        9,
        "mlkem_*_semi_expanded_decaps_test.kat"
    );
}

#[test]
fn ml_kem_512_passes_every_wycheproof_test() {
    check_every_file(ParameterSet::MlKem512);
}

#[test]
fn ml_kem_768_passes_every_wycheproof_test() {
    check_every_file(ParameterSet::MlKem768);
}

#[test]
fn ml_kem_1024_passes_every_wycheproof_test() {
    check_every_file(ParameterSet::MlKem1024);
}
