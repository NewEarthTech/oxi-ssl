//! Known-answer tests for AES-CMAC: the NIST ACVP CMAC-AES set (the first 4
//! tests of each group, generation and verification, with 64-, 88-, and
//! 128-bit tags), Wycheproof's aes_cmac file, and the examples of RFC 4493.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, Cmac};
use oxi_ssl_conformance::kat::{self, Record};

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

/// The full 16-byte tag of `message` under `key`, fed in two pieces.
fn cmac(key: &[u8], message: &[u8]) -> [u8; 16] {
    let mut mac = Cmac::new(Aes::new(key).unwrap_or_else(|err| panic!("{err}")));
    let (a, b) = message.split_at(message.len() / 3);
    mac.update(a);
    mac.update(b);
    let mut tag = [0; 16];
    mac.finalize_into(&mut tag);
    tag
}

#[test]
fn acvp_cmac_aes() {
    let records = kat::load("acvp/cmac-aes.kat").unwrap_or_else(|err| panic!("{err}"));
    let (mut generated, mut verified, mut refused) = (0, 0, 0);
    for record in &records {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let mac_len =
            usize::try_from(record.number("macLen").expect("macLen") / 8).expect("length");
        let message = field(record, "message");
        let msg_len = record.number("msgLen").expect("msgLen");
        assert_eq!(8 * message.len() as u64, msg_len, "{at}: whole bytes");
        let tag = cmac(&field(record, "key"), &message);
        let matches = tag[..mac_len] == field(record, "mac")[..];
        match (record.get("direction"), record.get("testPassed")) {
            (Some("gen"), None) => {
                assert!(matches, "{at}");
                generated += 1;
            }
            (Some("ver"), Some("true")) => {
                assert!(matches, "{at}");
                verified += 1;
            }
            (Some("ver"), Some("false")) => {
                assert!(!matches, "{at}");
                refused += 1;
            }
            other => panic!("{at}: {other:?}"),
        }
    }
    assert_eq!((generated, verified, refused), (108, 76, 32));
}

/// Wycheproof: valid tags match, modified ones do not, and keys of a length
/// AES does not take are refused.
#[test]
fn wycheproof_aes_cmac() {
    let records = kat::load("wycheproof/aes_cmac.kat").unwrap_or_else(|err| panic!("{err}"));
    let (mut valid, mut invalid, mut bad_keys) = (0, 0, 0);
    for record in &records {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let key = field(record, "key");
        if Aes::new(&key).is_err() {
            assert_eq!(record.get("result"), Some("invalid"), "{at}");
            assert!(
                record
                    .get("flags")
                    .unwrap_or_default()
                    .contains("InvalidKeySize"),
                "{at}"
            );
            bad_keys += 1;
            continue;
        }
        let matches = cmac(&key, &field(record, "msg"))[..] == field(record, "tag")[..];
        match record.get("result") {
            Some("valid") => {
                assert!(matches, "{at}");
                valid += 1;
            }
            Some("invalid") => {
                assert!(!matches, "{at}");
                invalid += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    assert_eq!((valid, invalid, bad_keys), (63, 243, 5));
}

#[test]
fn rfc_4493_examples() {
    let records = kat::load("rfc-aes-modes/rfc4493.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in &records {
        let tag = cmac(&field(record, "key"), &field(record, "message"));
        assert_eq!(tag.to_vec(), field(record, "mac"), "line {}", record.line);
    }
    assert_eq!(records.len(), 4);
}
