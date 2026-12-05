//! SLH-DSA known-answer tests: the NIST ACVP keyGen, sigGen and sigVer
//! vectors for FIPS 205, plain and `-tr1`.
//!
//! Each record goes to the one function its group's interface names
//! (docs/research/pqc-vectors.md): keyGen to `SigningKey::from_seeds`;
//! sigGen and sigVer by `signatureInterface`, `preHash` and `deterministic`
//! to `sign_internal`, `sign`, `sign_deterministic`, `sign_prehash`,
//! `sign_prehash_deterministic`, `verify_internal`, `verify` and
//! `verify_prehash`. A hedged test's `additionalRandomness` reaches `sign`
//! and `sign_prehash` through an `Rng` that holds exactly those bytes.
//!
//! The `-tr1` files also carry the six `-24` sets of the draft SP 800-230,
//! which are outside the roadmap. Their records are skipped and counted, and
//! every record of every file is either checked or skipped as a `-24` set.

#![forbid(unsafe_code)]

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkey::slh_dsa::{ParameterSet, SigningKey, VerifyingKey};
use oxi_ssl::rand::{Error as RandError, Rng};
use oxi_ssl_conformance::kat::{self, Record};

const KEYGEN: &str = "acvp/SLH-DSA-keyGen-FIPS205.kat";
const KEYGEN_TR1: &str = "acvp/SLH-DSA-keyGen-FIPS205-tr1.kat";
const SIGGEN_SHA2_128S: &str = "acvp/SLH-DSA-sigGen-FIPS205.SHA2-128s.kat";
const SIGGEN_SHAKE_128S: &str = "acvp/SLH-DSA-sigGen-FIPS205.SHAKE-128s.kat";
const SIGGEN_TR1: &str = "acvp/SLH-DSA-sigGen-FIPS205-tr1.internal.kat";
const SIGVER_SHA2_128S: &str = "acvp/SLH-DSA-sigVer-FIPS205.SHA2-128s.kat";
const SIGVER_SHAKE_128S: &str = "acvp/SLH-DSA-sigVer-FIPS205.SHAKE-128s.kat";
const SIGVER_TR1_SHA2: &str = "acvp/SLH-DSA-sigVer-FIPS205-tr1.SHA2-128-24.kat";
const SIGVER_TR1_SHAKE: &str = "acvp/SLH-DSA-sigVer-FIPS205-tr1.SHAKE-128-24.kat";

const FILES: [&str; 9] = [
    KEYGEN,
    KEYGEN_TR1,
    SIGGEN_SHA2_128S,
    SIGGEN_SHAKE_128S,
    SIGGEN_TR1,
    SIGVER_SHA2_128S,
    SIGVER_SHAKE_128S,
    SIGVER_TR1_SHA2,
    SIGVER_TR1_SHAKE,
];

fn load(file: &str) -> Vec<Record> {
    kat::load(file).unwrap_or_else(|err| panic!("{err}"))
}

fn text<'r>(file: &str, record: &'r Record, key: &str) -> &'r str {
    record
        .get(key)
        .unwrap_or_else(|| panic!("{file}:{}: no {key}", record.line))
}

fn bytes(file: &str, record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("{file}:{}: no hex {key}", record.line))
}

fn flag(file: &str, record: &Record, key: &str) -> bool {
    match text(file, record, key) {
        "true" => true,
        "false" => false,
        other => panic!("{file}:{}: {key} = {other}", record.line),
    }
}

/// Whether a record's parameter set is one of the six SP 800-230 sets.
fn is_sp800_230(name: &str) -> bool {
    name.ends_with("-24")
}

/// Runs `check` on every record of `file` for `set` and returns how many it
/// checked.
fn check_set(file: &str, set: ParameterSet, check: fn(&str, ParameterSet, &Record)) -> usize {
    let records: Vec<Record> = load(file)
        .into_iter()
        .filter(|record| text(file, record, "parameterSet") == set.name())
        .collect();
    for record in &records {
        check(file, set, record);
    }
    println!("{file}: {}: {} records", set.name(), records.len());
    records.len()
}

/// The number of SP 800-230 records in `file`.
fn sp800_230_records(file: &str) -> usize {
    load(file)
        .iter()
        .filter(|record| is_sp800_230(text(file, record, "parameterSet")))
        .count()
}

/// An `Rng` that hands out the given bytes, then fails.
struct Fixed(Vec<u8>);

impl Rng for Fixed {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        if dest.len() > self.0.len() {
            return Err(RandError::EntropyUnavailable);
        }
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

fn check_keygen(file: &str, set: ParameterSet, record: &Record) {
    let key = SigningKey::from_seeds(
        set,
        &bytes(file, record, "skSeed"),
        &bytes(file, record, "skPrf"),
        &bytes(file, record, "pkSeed"),
    )
    .unwrap_or_else(|err| panic!("{file}:{}: {err}", record.line));
    assert_eq!(
        (
            key.to_bytes().to_vec(),
            key.verifying_key().as_bytes().to_vec()
        ),
        (bytes(file, record, "sk"), bytes(file, record, "pk")),
        "{file}:{}",
        record.line
    );
}

fn check_sig_gen(file: &str, set: ParameterSet, record: &Record) {
    let line = record.line;
    let key = SigningKey::from_bytes(set, &bytes(file, record, "sk"))
        .unwrap_or_else(|err| panic!("{file}:{line}: {err}"));
    let verifying_key = key.verifying_key();
    assert_eq!(
        verifying_key.as_bytes(),
        bytes(file, record, "pk"),
        "{file}:{line}"
    );
    let message = bytes(file, record, "message");
    let addrnd =
        (!flag(file, record, "deterministic")).then(|| bytes(file, record, "additionalRandomness"));
    let external = text(file, record, "signatureInterface") == "external";
    // External hedged signing draws addrnd from the generator.
    let mut rng = Fixed(addrnd.clone().filter(|_| external).unwrap_or_default());
    let signature = match text(file, record, "signatureInterface") {
        "internal" => key.sign_internal(&message, addrnd.as_deref()),
        "external" => {
            let context = bytes(file, record, "context");
            match (text(file, record, "preHash"), addrnd.is_some()) {
                ("pure", false) => key.sign_deterministic(&message, &context),
                ("pure", true) => key.sign(&message, &context, &mut rng),
                ("preHash", hedged) => {
                    let hash = hash_alg(file, record);
                    if hedged {
                        key.sign_prehash(&message, &context, hash, &mut rng)
                    } else {
                        key.sign_prehash_deterministic(&message, &context, hash)
                    }
                }
                (other, _) => panic!("{file}:{line}: preHash = {other}"),
            }
        }
        other => panic!("{file}:{line}: signatureInterface = {other}"),
    }
    .unwrap_or_else(|err| panic!("{file}:{line}: {err}"));
    assert!(rng.0.is_empty(), "{file}:{line}: addrnd not consumed");
    assert!(
        signature == bytes(file, record, "signature"),
        "{file}:{line}: signature differs"
    );
}

fn check_sig_ver(file: &str, set: ParameterSet, record: &Record) {
    let line = record.line;
    let key = VerifyingKey::from_bytes(set, &bytes(file, record, "pk"))
        .unwrap_or_else(|err| panic!("{file}:{line}: {err}"));
    let message = bytes(file, record, "message");
    let signature = bytes(file, record, "signature");
    let result = match text(file, record, "signatureInterface") {
        "internal" => key.verify_internal(&message, &signature),
        "external" => {
            let context = bytes(file, record, "context");
            match text(file, record, "preHash") {
                "pure" => key.verify(&message, &context, &signature),
                "preHash" => {
                    key.verify_prehash(&message, &context, hash_alg(file, record), &signature)
                }
                other => panic!("{file}:{line}: preHash = {other}"),
            }
        }
        other => panic!("{file}:{line}: signatureInterface = {other}"),
    };
    assert_eq!(
        result.is_ok(),
        flag(file, record, "testPassed"),
        "{file}:{line}: {} gave {result:?}",
        text(file, record, "reason")
    );
}

fn hash_alg(file: &str, record: &Record) -> Algorithm {
    let name = text(file, record, "hashAlg");
    Algorithm::from_name(name).unwrap_or_else(|| panic!("{file}:{}: hashAlg = {name}", record.line))
}

macro_rules! per_set {
    ($file:expr, $check:ident, $count:expr; $($test:ident => $set:ident),* $(,)?) => {
        $(
            #[test]
            fn $test() {
                assert_eq!(check_set($file, ParameterSet::$set, $check), $count);
            }
        )*
    };
}

per_set! { KEYGEN, check_keygen, 10;
    keygen_sha2_128s => Sha2_128s,
    keygen_sha2_128f => Sha2_128f,
    keygen_sha2_192s => Sha2_192s,
    keygen_sha2_192f => Sha2_192f,
    keygen_sha2_256s => Sha2_256s,
    keygen_sha2_256f => Sha2_256f,
    keygen_shake_128s => Shake128s,
    keygen_shake_128f => Shake128f,
    keygen_shake_192s => Shake192s,
    keygen_shake_192f => Shake192f,
    keygen_shake_256s => Shake256s,
    keygen_shake_256f => Shake256f,
}

per_set! { KEYGEN_TR1, check_keygen, 10;
    keygen_tr1_sha2_128s => Sha2_128s,
    keygen_tr1_sha2_128f => Sha2_128f,
    keygen_tr1_sha2_192s => Sha2_192s,
    keygen_tr1_sha2_192f => Sha2_192f,
    keygen_tr1_sha2_256s => Sha2_256s,
    keygen_tr1_sha2_256f => Sha2_256f,
    keygen_tr1_shake_128s => Shake128s,
    keygen_tr1_shake_128f => Shake128f,
    keygen_tr1_shake_192s => Shake192s,
    keygen_tr1_shake_192f => Shake192f,
    keygen_tr1_shake_256s => Shake256s,
    keygen_tr1_shake_256f => Shake256f,
}

per_set! { SIGGEN_SHA2_128S, check_sig_gen, 21; siggen_sha2_128s => Sha2_128s }
per_set! { SIGGEN_SHAKE_128S, check_sig_gen, 20; siggen_shake_128s => Shake128s }

per_set! { SIGGEN_TR1, check_sig_gen, 1;
    siggen_tr1_sha2_128s => Sha2_128s,
    siggen_tr1_sha2_128f => Sha2_128f,
    siggen_tr1_sha2_192s => Sha2_192s,
    siggen_tr1_sha2_192f => Sha2_192f,
    siggen_tr1_sha2_256s => Sha2_256s,
    siggen_tr1_sha2_256f => Sha2_256f,
    siggen_tr1_shake_128s => Shake128s,
    siggen_tr1_shake_128f => Shake128f,
    siggen_tr1_shake_192s => Shake192s,
    siggen_tr1_shake_192f => Shake192f,
    siggen_tr1_shake_256s => Shake256s,
    siggen_tr1_shake_256f => Shake256f,
}

per_set! { SIGVER_SHA2_128S, check_sig_ver, 22; sigver_sha2_128s => Sha2_128s }
per_set! { SIGVER_SHAKE_128S, check_sig_ver, 22; sigver_shake_128s => Shake128s }

#[test]
fn keygen_tr1_skips_the_30_sp800_230_records() {
    assert_eq!(sp800_230_records(KEYGEN_TR1), 30);
}

#[test]
fn siggen_tr1_skips_the_6_sp800_230_records() {
    assert_eq!(sp800_230_records(SIGGEN_TR1), 6);
}

#[test]
fn sigver_tr1_sha2_holds_only_the_21_skipped_sp800_230_records() {
    let checked = ParameterSet::ALL
        .into_iter()
        .map(|set| check_set(SIGVER_TR1_SHA2, set, check_sig_ver))
        .sum::<usize>();
    assert_eq!((checked, sp800_230_records(SIGVER_TR1_SHA2)), (0, 21));
}

#[test]
fn sigver_tr1_shake_holds_only_the_21_skipped_sp800_230_records() {
    let checked = ParameterSet::ALL
        .into_iter()
        .map(|set| check_set(SIGVER_TR1_SHAKE, set, check_sig_ver))
        .sum::<usize>();
    assert_eq!((checked, sp800_230_records(SIGVER_TR1_SHAKE)), (0, 21));
}

#[test]
fn every_record_names_a_fips_205_set_or_an_sp800_230_set() {
    let unknown: Vec<String> = FILES
        .iter()
        .flat_map(|file| {
            load(file).into_iter().filter_map(move |record| {
                let name = text(file, &record, "parameterSet");
                (ParameterSet::from_name(name).is_none() && !is_sp800_230(name))
                    .then(|| format!("{file}:{}: {name}", record.line))
            })
        })
        .collect();
    assert!(unknown.is_empty(), "{unknown:?}");
}
