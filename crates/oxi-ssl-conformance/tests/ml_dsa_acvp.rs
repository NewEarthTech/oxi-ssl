//! NIST ACVP known-answer tests of ML-DSA (FIPS 204): every keyGen test,
//! and the trimmed sigGen and sigVer tests of the plain and `-tr1` files.
//!
//! docs/research/pqc-vectors.md maps each test group to the function it
//! calls. Hedged sigGen tests give rnd, which [`FixedRng`] hands to the
//! public signing functions as their randomness.

#![forbid(unsafe_code)]

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkey::ml_dsa::{ParameterSet, SigningKey, VerifyingKey};
use oxi_ssl::rand::{Error, Rng};
use oxi_ssl_conformance::kat::{self, Record};

const KEYGEN: &str = "acvp/ML-DSA-keyGen-FIPS204.kat";
const SIGGEN: &str = "acvp/ML-DSA-sigGen-FIPS204.kat";
const SIGGEN_TR1: &str = "acvp/ML-DSA-sigGen-FIPS204-tr1.seed.kat";
const SIGVER: &str = "acvp/ML-DSA-sigVer-FIPS204.kat";

/// A generator that yields one fixed rnd, once.
struct FixedRng(Option<[u8; 32]>);

impl Rng for FixedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let rnd = self.0.take().expect("signing draws rnd once");
        dest.copy_from_slice(&rnd);
        Ok(())
    }
}

/// The records of `file` for `set`.
fn records(file: &str, set: ParameterSet) -> Vec<Record> {
    let all = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    all.into_iter()
        .filter(|record| record.get("parameterSet") == Some(set.name()))
        .collect()
}

fn field<'a>(record: &'a Record, key: &str) -> &'a str {
    record
        .get(key)
        .unwrap_or_else(|| panic!("line {}: no {key}", record.line))
}

fn bytes(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: no hex {key}", record.line))
}

fn array<const N: usize>(record: &Record, key: &str) -> [u8; N] {
    bytes(record, key)
        .try_into()
        .unwrap_or_else(|_| panic!("line {}: {key} is not {N} bytes", record.line))
}

fn hash_alg(record: &Record) -> Algorithm {
    let name = field(record, "hashAlg");
    Algorithm::from_name(name).unwrap_or_else(|| panic!("line {}: hash {name}", record.line))
}

/// The four ways a sigGen or sigVer group passes its message in.
enum Interface {
    /// ML-DSA.Sign or Verify: message and context.
    Pure,
    /// HashML-DSA: message, context, and hash.
    PreHash,
    /// Sign_internal or Verify_internal over M′ as given.
    Internal,
    /// Sign_internal or Verify_internal given μ.
    ExternalMu,
}

fn interface(record: &Record) -> Interface {
    let fields = (
        field(record, "signatureInterface"),
        field(record, "preHash"),
        field(record, "externalMu"),
    );
    match fields {
        ("external", "pure", "false") => Interface::Pure,
        ("external", "preHash", "false") => Interface::PreHash,
        ("internal", "none", "false") => Interface::Internal,
        ("internal", "none", "true") => Interface::ExternalMu,
        other => panic!("line {}: unknown interface {other:?}", record.line),
    }
}

/// Signs as the record's group says, through the one function that
/// interface maps to.
fn sign(key: &SigningKey, record: &Record) -> Vec<u8> {
    let rnd: Option<[u8; 32]> = match field(record, "deterministic") {
        "true" => None,
        "false" => Some(array(record, "rnd")),
        other => panic!("line {}: deterministic = {other}", record.line),
    };
    let signed = match (interface(record), rnd) {
        (Interface::Pure, None) => {
            key.sign_deterministic(&bytes(record, "message"), &bytes(record, "context"))
        }
        (Interface::Pure, Some(rnd)) => key.sign(
            &bytes(record, "message"),
            &bytes(record, "context"),
            &mut FixedRng(Some(rnd)),
        ),
        (Interface::PreHash, None) => key.sign_prehash_deterministic(
            &bytes(record, "message"),
            &bytes(record, "context"),
            hash_alg(record),
        ),
        (Interface::PreHash, Some(rnd)) => key.sign_prehash(
            &bytes(record, "message"),
            &bytes(record, "context"),
            hash_alg(record),
            &mut FixedRng(Some(rnd)),
        ),
        (Interface::Internal, rnd) => {
            key.sign_internal(&bytes(record, "message"), &rnd.unwrap_or_default())
        }
        (Interface::ExternalMu, rnd) => key.sign_mu(&array(record, "mu"), &rnd.unwrap_or_default()),
    };
    signed.unwrap_or_else(|err| panic!("line {}: {err}", record.line))
}

/// Whether `signature` verifies under the record's interface.
fn verifies(key: &VerifyingKey, record: &Record, signature: &[u8]) -> bool {
    let result = match interface(record) {
        Interface::Pure => key.verify(
            &bytes(record, "message"),
            &bytes(record, "context"),
            signature,
        ),
        Interface::PreHash => key.verify_prehash(
            &bytes(record, "message"),
            &bytes(record, "context"),
            hash_alg(record),
            signature,
        ),
        Interface::Internal => key.verify_internal(&bytes(record, "message"), signature),
        Interface::ExternalMu => key.verify_mu(&array(record, "mu"), signature),
    };
    result.is_ok()
}

/// KeyGen_internal of each seed gives the expected pk and sk, and reading
/// sk back gives the same key.
fn keygen(set: ParameterSet) -> usize {
    let records = records(KEYGEN, set);
    for record in &records {
        let line = record.line;
        let key = SigningKey::from_seed(set, &array(record, "seed"));
        assert_eq!(
            key.verifying_key().as_bytes(),
            bytes(record, "pk"),
            "line {line}"
        );
        assert_eq!(*key.to_expanded(), bytes(record, "sk"), "line {line}");
        let read = SigningKey::from_expanded(set, &bytes(record, "sk"))
            .unwrap_or_else(|err| panic!("line {line}: {err}"));
        assert_eq!(read.verifying_key(), key.verifying_key(), "line {line}");
        assert_eq!(read.seed(), None);
    }
    records.len()
}

/// Each signature matches byte for byte and verifies. With `seed`, the key
/// comes from the seed and must expand to the record's sk; without it, the
/// key is the record's sk.
fn siggen(file: &str, set: ParameterSet, seed: bool) -> usize {
    let records = records(file, set);
    for record in &records {
        let line = record.line;
        let key = if seed {
            let key = SigningKey::from_seed(set, &array(record, "seed"));
            assert_eq!(*key.to_expanded(), bytes(record, "sk"), "line {line}");
            key
        } else {
            SigningKey::from_expanded(set, &bytes(record, "sk"))
                .unwrap_or_else(|err| panic!("line {line}: {err}"))
        };
        let public = key.verifying_key();
        assert_eq!(public.as_bytes(), bytes(record, "pk"), "line {line}");
        let signature = sign(&key, record);
        assert_eq!(signature, bytes(record, "signature"), "line {line}");
        assert!(verifies(&public, record, &signature), "line {line}");
    }
    records.len()
}

/// Each signature verifies exactly when the test says it passed.
fn sigver(set: ParameterSet) -> usize {
    let records = records(SIGVER, set);
    for record in &records {
        let line = record.line;
        let key = VerifyingKey::from_bytes(set, &bytes(record, "pk"))
            .unwrap_or_else(|err| panic!("line {line}: {err}"));
        let expected = match field(record, "testPassed") {
            "true" => true,
            "false" => false,
            other => panic!("line {line}: testPassed = {other}"),
        };
        let signature = bytes(record, "signature");
        assert_eq!(verifies(&key, record, &signature), expected, "line {line}");
    }
    records.len()
}

/// The records of each file per parameter set. Each file keeps two tests
/// of every sigGen group and one sigVer test per group for each reason,
/// plus a passing test of each pre-hash function the trim left out
/// (scripts/vectors/pqc.sh); ACVP's first group of each kind is ML-DSA-44's,
/// so the extra ones land there.
macro_rules! per_set {
    ($set:expr, $siggen_count:expr, $sigver_count:expr,
     $keygen:ident, $siggen:ident, $siggen_tr1:ident, $sigver:ident) => {
        #[test]
        fn $keygen() {
            assert_eq!(keygen($set), 25);
        }

        #[test]
        fn $siggen() {
            assert_eq!(siggen(SIGGEN, $set, false), $siggen_count);
        }

        #[test]
        fn $siggen_tr1() {
            assert_eq!(siggen(SIGGEN_TR1, $set, true), $siggen_count);
        }

        #[test]
        fn $sigver() {
            assert_eq!(sigver($set), $sigver_count);
        }
    };
}

per_set!(
    ParameterSet::MlDsa44,
    19,
    20,
    keygen_ml_dsa_44,
    siggen_ml_dsa_44,
    siggen_tr1_seed_ml_dsa_44,
    sigver_ml_dsa_44
);
per_set!(
    ParameterSet::MlDsa65,
    16,
    21,
    keygen_ml_dsa_65,
    siggen_ml_dsa_65,
    siggen_tr1_seed_ml_dsa_65,
    sigver_ml_dsa_65
);
per_set!(
    ParameterSet::MlDsa87,
    16,
    22,
    keygen_ml_dsa_87,
    siggen_ml_dsa_87,
    siggen_tr1_seed_ml_dsa_87,
    sigver_ml_dsa_87
);
