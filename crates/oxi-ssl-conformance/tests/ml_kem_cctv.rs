//! C2SP CCTV tests of ML-KEM (FIPS 203) through `oxi_ssl::pkey::ml_kem`:
//! the accumulated test, the modulus, strcmp, and unlucky-sample vectors.
//!
//! CCTV's accumulated hashes and unlucky-sample keys come from the FIPS 203
//! draft's key generation, which leaves the k byte out of G
//! (docs/research/pqc-vectors.md, "ML-KEM: what to know first"). So the
//! accumulated test checks the final-FIPS 203 hashes that document lists, and
//! Go's published TestAccumulated hashes for ML-KEM-768, not the hashes in
//! `cctv/ML-KEM-accumulated.kat`; and the unlucky-sample test runs
//! encapsulation and decapsulation, not key generation.

#![forbid(unsafe_code)]

use oxi_ssl::hash::{Shake128, Xof, XofReader};
use oxi_ssl::pkey::ml_kem::{DecapsulationKey, EncapsulationKey, Error, ParameterSet, SEED_LEN};
use oxi_ssl_conformance::kat::{self, Record};
use oxi_ssl_conformance::to_hex;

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

/// The accumulated hashes under final FIPS 203 after 100, 1,000 and 10,000
/// iterations, from the table in docs/research/pqc-vectors.md.
fn accumulated_hashes(set: ParameterSet) -> [(usize, &'static str); 3] {
    match set {
        ParameterSet::MlKem512 => [
            (
                100,
                "449120c6e320ef3e9fbfa2316e5f2d2e1e6dd37d8ff5d086d5d2db7d42aff0a1",
            ),
            (
                1_000,
                "9144b1054d29546b0f7fdd2e48dbb6d68c573dd468845c5e97eb2dba77a8f1e9",
            ),
            (
                10_000,
                "705dcffc87f4e67e35a09dcaa31772e86f3341bd3ccf1e78a5fef99ae6a35a13",
            ),
        ],
        ParameterSet::MlKem768 => [
            (
                100,
                "8d65b902f28edc683cebee2872962fd165a4d197c9e24ec74caa4470270df0b7",
            ),
            (
                1_000,
                "5706194c22e3e0977b570e636de7364abce0609b341433cc4eb48062080b7c76",
            ),
            (
                10_000,
                "f959d18d3d1180121433bf0e05f11e7908cf9d03edc150b2b07cb90bef5bc1c1",
            ),
        ],
        ParameterSet::MlKem1024 => [
            (
                100,
                "c3ffe9ebecfa479c142656cbfbc6417efa05b77e994fe538eef4daed166363df",
            ),
            (
                1_000,
                "df23d235ef494a38b2de2deda2704bb1312dd88ef6987ec4fc6f08fe5963ed7f",
            ),
            (
                10_000,
                "e3bf82b013307b2e9d47dde791ff6dfc82e694e6382404abdb948b908b75bad5",
            ),
        ],
        _ => panic!("no accumulated hashes for {}", set.name()),
    }
}

/// Go's `crypto/mlkem` TestAccumulated hashes for ML-KEM-768 after 100 and
/// 10,000 iterations, as docs/research/pqc-vectors.md quotes them.
const GO_ML_KEM_768: [(usize, &str); 2] = [
    (
        100,
        "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415",
    ),
    (
        10_000,
        "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc",
    ),
];

/// Accumulated hashes, each after its number of iterations.
type Hashes = Vec<(usize, String)>;

fn owned(hashes: &[(usize, &str)]) -> Hashes {
    hashes
        .iter()
        .map(|&(n, hash)| (n, hash.to_string()))
        .collect()
}

fn squeeze(accumulator: &Shake128) -> String {
    let mut hash = [0u8; 32];
    accumulator.clone().reader().read(&mut hash);
    to_hex(&hash)
}

/// The accumulated test as docs/research/pqc-vectors.md describes it: one
/// SHAKE128 stream with no input supplies d, z, m and a random ciphertext
/// each iteration, and CCTV's accumulator absorbs ek, dk, c, K and the
/// implicit-rejection key. Go's accumulator reads the same stream and absorbs
/// ek, c, K and the implicit-rejection key. Returns both accumulators'
/// hashes after `checkpoints` iterations.
fn accumulate(set: ParameterSet, checkpoints: &[usize]) -> (Hashes, Hashes) {
    let mut stream = Shake128::default();
    let mut source = stream.reader();
    let mut cctv = Shake128::default();
    let mut go = Shake128::default();
    let (mut cctv_hashes, mut go_hashes) = (Vec::new(), Vec::new());
    let last = checkpoints.iter().copied().max().unwrap_or(0);
    for iteration in 1..=last {
        let mut seed = [0u8; SEED_LEN];
        let mut m = [0u8; 32];
        source.read(&mut seed);
        source.read(&mut m);
        let dk = DecapsulationKey::from_seed(set, &seed);
        let ek = dk.encapsulation_key();
        let (c, k) = ek.encapsulate_internal(&m);
        let decapsulated = dk.decapsulate(&c).unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(decapsulated, k, "iteration {iteration}: decapsulation");
        let mut random_c = vec![0u8; set.ciphertext_len()];
        source.read(&mut random_c);
        let rejected = dk
            .decapsulate(&random_c)
            .unwrap_or_else(|err| panic!("{err}"));
        for part in [
            ek.as_bytes(),
            &dk.to_expanded(),
            &c,
            k.as_bytes(),
            rejected.as_bytes(),
        ] {
            cctv.update(part);
        }
        for part in [ek.as_bytes(), &c, k.as_bytes(), rejected.as_bytes()] {
            go.update(part);
        }
        if checkpoints.contains(&iteration) {
            cctv_hashes.push((iteration, squeeze(&cctv)));
            go_hashes.push((iteration, squeeze(&go)));
        }
    }
    (cctv_hashes, go_hashes)
}

/// Returns the number of hashes compared.
fn check_accumulated(set: ParameterSet) -> usize {
    let expected = owned(&accumulated_hashes(set));
    let checkpoints: Vec<usize> = expected.iter().map(|&(n, _)| n).collect();
    let (cctv, go) = accumulate(set, &checkpoints);
    assert_eq!(cctv, expected, "{} accumulated", set.name());
    if set != ParameterSet::MlKem768 {
        return cctv.len();
    }
    let go_expected = owned(&GO_ML_KEM_768);
    let go: Hashes = go
        .into_iter()
        .filter(|(n, _)| go_expected.iter().any(|(e, _)| e == n))
        .collect();
    assert_eq!(go, go_expected, "Go TestAccumulated");
    cctv.len() + go.len()
}

/// Every key in the modulus file has one coefficient of t̂ at or above q, so
/// the section 7.2 modulus check rejects it.
fn check_modulus(set: ParameterSet) -> usize {
    let records = records("cctv/ML-KEM-modulus.kat", set);
    for record in &records {
        assert_eq!(
            record.get("result"),
            Some("invalid"),
            "line {}",
            record.line
        );
        let result = EncapsulationKey::from_bytes(set, &hex(record, "ek"));
        assert_eq!(
            result.err(),
            Some(Error::KeyModulus),
            "line {}",
            record.line
        );
    }
    records.len()
}

/// The re-encryption differs from the ciphertext only after a zero byte, so
/// Decaps must take the implicit-rejection path.
fn check_strcmp(set: ParameterSet) -> usize {
    let records = records("cctv/ML-KEM-strcmp.kat", set);
    for record in &records {
        let at = record.line;
        let dk = DecapsulationKey::from_expanded(set, &hex(record, "dk"))
            .unwrap_or_else(|err| panic!("line {at}: {err}"));
        let k = dk
            .decapsulate(&hex(record, "c"))
            .unwrap_or_else(|err| panic!("line {at}: {err}"));
        assert_eq!(k.as_bytes()[..], hex(record, "K"), "line {at}: K");
    }
    records.len()
}

/// ρ makes SampleNTT read more than 575 bytes for Â[0, 0]. The keys come from
/// the draft key generation, so these test Encaps, Decaps and the hash check
/// of dk.
fn check_unlucky_sample(set: ParameterSet) -> usize {
    let records = records("cctv/ML-KEM-unluckysample.kat", set);
    for record in &records {
        let at = record.line;
        let ek = EncapsulationKey::from_bytes(set, &hex(record, "ek"))
            .unwrap_or_else(|err| panic!("line {at}: {err}"));
        let m: [u8; 32] = hex(record, "m")
            .try_into()
            .unwrap_or_else(|_| panic!("line {at}: m is not 32 bytes"));
        let (c, k) = ek.encapsulate_internal(&m);
        assert_eq!(c, hex(record, "c"), "line {at}: c");
        assert_eq!(k.as_bytes()[..], hex(record, "K"), "line {at}: K");
        let dk = DecapsulationKey::from_expanded(set, &hex(record, "dk"))
            .unwrap_or_else(|err| panic!("line {at}: {err}"));
        let decapsulated = dk
            .decapsulate(&c)
            .unwrap_or_else(|err| panic!("line {at}: {err}"));
        assert_eq!(decapsulated, k, "line {at}: decapsulation");
    }
    records.len()
}

#[test]
fn ml_kem_512_passes_every_cctv_vector() {
    let set = ParameterSet::MlKem512;
    assert_eq!(check_modulus(set), 14, "modulus");
    assert_eq!(check_strcmp(set), 1, "strcmp");
    assert_eq!(check_unlucky_sample(set), 1, "unlucky sample");
    assert_eq!(check_accumulated(set), 3, "accumulated");
}

#[test]
fn ml_kem_768_passes_every_cctv_vector() {
    let set = ParameterSet::MlKem768;
    assert_eq!(check_modulus(set), 19, "modulus");
    assert_eq!(check_strcmp(set), 1, "strcmp");
    assert_eq!(check_unlucky_sample(set), 1, "unlucky sample");
    assert_eq!(check_accumulated(set), 5, "accumulated");
}

#[test]
fn ml_kem_1024_passes_every_cctv_vector() {
    let set = ParameterSet::MlKem1024;
    assert_eq!(check_modulus(set), 25, "modulus");
    assert_eq!(check_strcmp(set), 1, "strcmp");
    assert_eq!(check_unlucky_sample(set), 1, "unlucky sample");
    assert_eq!(check_accumulated(set), 3, "accumulated");
}
