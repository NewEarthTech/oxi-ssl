//! Known-answer tests for the ML-DSA-MU digest, `oxi_ssl::hash::MlDsaMu`,
//! against the NIST ACVP ML-DSA vectors of `vectors/acvp/`.
//!
//! An ML-DSA signature is a function of the key, μ and rnd, so a μ computed
//! apart from the signer is right when signing it with the record's key and
//! rnd gives the record's signature. Every external pure sigGen record is
//! signed that way, and every external pure sigVer record is verified
//! through the μ the digest gives, to the record's verdict. Each μ must also
//! equal the one the verifying key computes itself.

#![forbid(unsafe_code)]

use oxi_ssl::hash::MlDsaMu;
use oxi_ssl::pkey::ml_dsa::{ParameterSet, SigningKey, VerifyingKey};
use oxi_ssl_conformance::kat::{self, Record};

const SIGGEN: [&str; 2] = [
    "acvp/ML-DSA-sigGen-FIPS204.kat",
    "acvp/ML-DSA-sigGen-FIPS204-tr1.seed.kat",
];
const SIGVER: &str = "acvp/ML-DSA-sigVer-FIPS204.kat";

fn field<'r>(file: &str, record: &'r Record, key: &str) -> &'r str {
    record
        .get(key)
        .unwrap_or_else(|| panic!("{file}:{}: no {key}", record.line))
}

fn bytes(file: &str, record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("{file}:{}: no hex {key}", record.line))
}

/// The external pure records of `file`, whose message M′ is
/// `0 || len(ctx) || ctx || M`.
fn pure_records(file: &str) -> Vec<Record> {
    kat::load(file)
        .unwrap_or_else(|err| panic!("{err}"))
        .into_iter()
        .filter(|record| {
            record.get("signatureInterface") == Some("external")
                && record.get("preHash") == Some("pure")
        })
        .collect()
}

/// μ from the digest, after checking it against the verifying key's own.
fn mu(file: &str, record: &Record) -> (VerifyingKey, [u8; 64]) {
    let set = ParameterSet::from_name(field(file, record, "parameterSet"))
        .unwrap_or_else(|| panic!("{file}:{}: parameter set", record.line));
    let public_key = bytes(file, record, "pk");
    let context = bytes(file, record, "context");
    let message = bytes(file, record, "message");
    let mut digest = MlDsaMu::new(&public_key, &context)
        .unwrap_or_else(|err| panic!("{file}:{}: {err}", record.line));
    let (head, tail) = message.split_at(message.len() / 3);
    digest.update(head);
    digest.update(tail);
    let mut mu = [0u8; MlDsaMu::OUTPUT_LEN];
    digest.finalize_into(&mut mu);
    let key = VerifyingKey::from_bytes(set, &public_key)
        .unwrap_or_else(|err| panic!("{file}:{}: {err}", record.line));
    let own = key
        .compute_mu(&message, &context)
        .unwrap_or_else(|err| panic!("{file}:{}: {err}", record.line));
    assert_eq!(mu, own, "{file}:{}: μ", record.line);
    (key, mu)
}

#[test]
fn signing_the_digests_mu_gives_every_pure_acvp_signature() {
    let mut signed = 0;
    for file in SIGGEN {
        for record in pure_records(file) {
            let (key, mu) = mu(file, &record);
            let set = key.parameter_set();
            let signing_key = SigningKey::from_expanded(set, &bytes(file, &record, "sk"))
                .unwrap_or_else(|err| panic!("{file}:{}: {err}", record.line));
            let rnd: [u8; 32] = match field(file, &record, "deterministic") {
                "true" => [0; 32],
                _ => bytes(file, &record, "rnd")
                    .try_into()
                    .unwrap_or_else(|_| panic!("{file}:{}: rnd", record.line)),
            };
            let signature = signing_key
                .sign_mu(&mu, &rnd)
                .unwrap_or_else(|err| panic!("{file}:{}: {err}", record.line));
            assert!(
                signature == bytes(file, &record, "signature"),
                "{file}:{}: signature differs",
                record.line
            );
            signed += 1;
        }
    }
    assert_eq!(signed, 24);
}

#[test]
fn verifying_through_the_digests_mu_gives_every_pure_acvp_verdict() {
    let records = pure_records(SIGVER);
    for record in &records {
        let (key, mu) = mu(SIGVER, record);
        let verified = key.verify_mu(&mu, &bytes(SIGVER, record, "signature"));
        assert_eq!(
            verified.is_ok(),
            field(SIGVER, record, "testPassed") == "true",
            "{SIGVER}:{}: {}",
            record.line,
            field(SIGVER, record, "reason")
        );
    }
    assert_eq!(records.len(), 15);
}
