//! Known-answer tests for AES-CBC with ciphertext stealing: the NIST ACVP
//! AES-CBC-CS1, -CS2, and -CS3 sets, trimmed to the first 8 tests of each
//! group, and the CBC-CS3 examples of RFC 3962 appendix B.
//!
//! ACVP gives payloads in bits, and some end inside a byte. OpenSSL and
//! oxi-ssl take whole bytes, so those records are counted and skipped.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, BLOCK_SIZE, CtsMode, cbc_cts_decrypt, cbc_cts_encrypt};
use oxi_ssl_conformance::kat::{self, Record};

/// Records per ACVP file; each test names how many of them have a payload
/// of whole bytes.
const ACVP_RECORDS: usize = 456;

/// RFC 3962 appendix B has six examples.
const RFC_RECORDS: usize = 6;

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn block(bytes: &[u8]) -> [u8; BLOCK_SIZE] {
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("{} bytes is not one block", bytes.len()))
}

fn cipher(key: &[u8]) -> Aes {
    Aes::new(key).unwrap_or_else(|err| panic!("{err}"))
}

fn acvp(file: &str, mode: CtsMode, byte_records: usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in &records {
        let at = format!("{file} line {}: tcId {:?}", record.line, record.get("tcId"));
        let bits = record.number("payloadLen").expect("payloadLen");
        if bits % 8 != 0 {
            continue;
        }
        let aes = cipher(&field(record, "key"));
        let iv = block(&field(record, "iv"));
        let (pt, ct) = (field(record, "pt"), field(record, "ct"));
        let mut buffer = match record.get("direction") {
            Some("encrypt") => {
                let mut buffer = pt.clone();
                cbc_cts_encrypt(&aes, &iv, &mut buffer, mode)
                    .unwrap_or_else(|err| panic!("{at}: {err}"));
                assert_eq!(buffer, ct, "{at}");
                buffer
            }
            Some("decrypt") => ct.clone(),
            other => panic!("{at}: direction {other:?}"),
        };
        cbc_cts_decrypt(&aes, &iv, &mut buffer, mode).unwrap_or_else(|err| panic!("{at}: {err}"));
        assert_eq!(buffer, pt, "{at}");
        checked += 1;
    }
    assert_eq!(
        (records.len(), checked),
        (ACVP_RECORDS, byte_records),
        "{file}"
    );
}

#[test]
fn acvp_aes_cbc_cs1() {
    acvp("acvp/aes-cbc-cs1.kat", CtsMode::Cs1, 255);
}

#[test]
fn acvp_aes_cbc_cs2() {
    acvp("acvp/aes-cbc-cs2.kat", CtsMode::Cs2, 246);
}

#[test]
fn acvp_aes_cbc_cs3() {
    acvp("acvp/aes-cbc-cs3.kat", CtsMode::Cs3, 257);
}

/// RFC 3962's Kerberos ciphertext stealing is CBC-CS3, the addendum to SP
/// 800-38A says; its examples run from 17 to 64 bytes.
#[test]
fn rfc_3962_examples_are_cbc_cs3() {
    let records = kat::load("rfc-aes-modes/rfc3962.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in &records {
        let at = format!("line {}", record.line);
        let aes = cipher(&field(record, "key"));
        let iv = block(&field(record, "iv"));
        let (input, output) = (field(record, "input"), field(record, "output"));
        let mut buffer = input.clone();
        cbc_cts_encrypt(&aes, &iv, &mut buffer, CtsMode::Cs3).unwrap();
        assert_eq!(buffer, output, "{at}");
        cbc_cts_decrypt(&aes, &iv, &mut buffer, CtsMode::Cs3).unwrap();
        assert_eq!(buffer, input, "{at}");
    }
    assert_eq!(records.len(), RFC_RECORDS);
}
