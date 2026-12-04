//! Known-answer tests for ECDH over P-256, P-384, and P-521: the NIST CAVP
//! ECC CDH primitive vectors and the Wycheproof ecpoint vectors.

#![forbid(unsafe_code)]

use oxi_ssl::pkey::ec::{Curve, Error, PrivateKey, PublicKey};
use oxi_ssl_conformance::kat::{self, Record};

fn curve(record: &Record) -> Curve {
    let name = record.get("curve").expect("curve field");
    Curve::from_name(name).unwrap_or_else(|| panic!("unknown curve {name}"))
}

/// The hex value of `key` as an integer at exactly `len` bytes: leading zero
/// bytes are dropped, then the value is left-padded.
fn fixed(record: &Record, key: &str, len: usize) -> Vec<u8> {
    let bytes = record
        .bytes(key)
        .unwrap_or_else(|| panic!("hex field {key}"));
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let value = &bytes[start..];
    let mut out = vec![0; len.saturating_sub(value.len())];
    out.extend_from_slice(value);
    out
}

fn uncompressed(x: &[u8], y: &[u8]) -> Vec<u8> {
    [&[0x04][..], x, y].concat()
}

#[test]
fn cavp_cdh_primitive_matches_every_record() {
    let records = kat::load("cavp/ecc-cdh.kat").expect("vector file");
    assert_eq!(records.len(), 75, "25 records for each curve");
    for record in &records {
        let curve = curve(record);
        let (field, order) = (curve.field_len(), curve.order_len());
        let context = format!("{curve:?} count {}", record.get("count").unwrap_or("?"));

        let ours = PrivateKey::from_bytes(curve, &fixed(record, "diut", order)).expect(&context);
        let expected_public = uncompressed(
            &fixed(record, "qiutx", field),
            &fixed(record, "qiuty", field),
        );
        assert_eq!(
            ours.public_key().to_sec1(false),
            expected_public,
            "{context}"
        );

        let peer_bytes = uncompressed(
            &fixed(record, "qcavsx", field),
            &fixed(record, "qcavsy", field),
        );
        let peer = PublicKey::from_sec1(curve, &peer_bytes).expect(&context);
        let shared = ours.diffie_hellman(&peer).expect(&context);
        assert_eq!(shared.as_bytes(), fixed(record, "ziut", field), "{context}");
    }
}

/// Runs a Wycheproof ecpoint file. A valid or acceptable record must give its
/// shared secret; the only acceptable records are compressed public keys,
/// which this implementation reads. An invalid record must fail.
fn wycheproof_ecdh(file: &str, expected_records: usize) {
    let records = kat::load(file).expect("vector file");
    assert_eq!(records.len(), expected_records, "{file}");
    let mut checked = 0;
    for record in &records {
        let curve = curve(record);
        let context = format!(
            "{file} tcId {} ({})",
            record.get("tcId").unwrap_or("?"),
            record.get("comment").unwrap_or("")
        );
        let public = record.bytes("public").expect("public");
        let private = record.bytes("private").expect("private");
        let outcome = PrivateKey::from_bytes(curve, &private).and_then(|key| {
            let peer = PublicKey::from_sec1(curve, &public)?;
            key.diffie_hellman(&peer)
        });
        match record.get("result") {
            Some("valid" | "acceptable") => {
                let shared = outcome.unwrap_or_else(|err| panic!("{context}: {err}"));
                assert_eq!(
                    shared.as_bytes(),
                    record.bytes("shared").expect("shared"),
                    "{context}"
                );
            }
            Some("invalid") => {
                assert!(outcome.is_err(), "{context}: accepted an invalid record");
            }
            other => panic!("{context}: unknown result {other:?}"),
        }
        checked += 1;
    }
    assert_eq!(checked, expected_records);
}

#[test]
fn wycheproof_ecdh_p256() {
    wycheproof_ecdh("wycheproof/ecdh_secp256r1_ecpoint.kat", 355);
}

#[test]
fn wycheproof_ecdh_p384() {
    wycheproof_ecdh("wycheproof/ecdh_secp384r1_ecpoint.kat", 790);
}

#[test]
fn wycheproof_ecdh_p521() {
    wycheproof_ecdh("wycheproof/ecdh_secp521r1_ecpoint.kat", 661);
}

#[test]
fn diffie_hellman_rejects_a_peer_on_another_curve() {
    let ours = PrivateKey::from_bytes(Curve::P256, &[0x11; 32]).expect("key");
    let theirs = PrivateKey::from_bytes(Curve::P384, &[0x22; 48]).expect("key");
    assert_eq!(
        ours.diffie_hellman(theirs.public_key()).unwrap_err(),
        Error::CurveMismatch
    );
}

#[test]
fn shared_secret_is_the_field_length() {
    let mut seven = [0u8; 66];
    seven[65] = 7;
    let ours = PrivateKey::from_bytes(Curve::P521, &[0x01; 66]).expect("key");
    let theirs = PrivateKey::from_bytes(Curve::P521, &seven).expect("key");
    let shared = ours.diffie_hellman(theirs.public_key()).expect("shared");
    assert_eq!(shared.as_bytes().len(), 66);
}
