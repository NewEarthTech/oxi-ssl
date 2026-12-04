//! Known-answer tests for AES-CTR: the NIST ACVP AES-CTR set, whose payloads
//! are given in bits. A payload of `n` bits is the first `n` bits of its hex
//! field; the rest of the last byte is zero in the input and the output.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, BLOCK_SIZE, Ctr};
use oxi_ssl_conformance::kat::{self, Record};

const ACVP_FILE: &str = "acvp/aes-ctr.kat";

/// Records in [`ACVP_FILE`]: three key sizes, both directions, 25 each, of
/// which 52 have a payload that ends inside a byte.
const ACVP_RECORDS: usize = 150;
const ACVP_PARTIAL_BYTE_RECORDS: usize = 52;

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

#[test]
fn acvp_aes_ctr() {
    let records = kat::load(ACVP_FILE).unwrap_or_else(|err| panic!("{err}"));
    let mut partial_bytes = 0;
    for record in &records {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let aes = Aes::new(&field(record, "key")).unwrap_or_else(|err| panic!("{err}"));
        let iv: [u8; BLOCK_SIZE] = field(record, "iv")
            .try_into()
            .unwrap_or_else(|_| panic!("{at}: iv length"));
        let (input, expected) = match record.get("direction") {
            Some("encrypt") => (field(record, "pt"), field(record, "ct")),
            Some("decrypt") => (field(record, "ct"), field(record, "pt")),
            other => panic!("{at}: direction {other:?}"),
        };
        let bits = record
            .number("payloadLen")
            .unwrap_or_else(|| panic!("{at}: payloadLen"));
        assert_eq!(input.len() as u64, bits.div_ceil(8), "{at}: payload length");

        let mut output = input;
        Ctr::new(&aes, &iv).apply_keystream(&mut output);
        if bits % 8 != 0 {
            let keep = 0xffu8 << (8 - bits % 8);
            if let Some(last) = output.last_mut() {
                *last &= keep;
            }
            partial_bytes += 1;
        }
        assert_eq!(output, expected, "{at}");
    }
    assert_eq!(
        (records.len(), partial_bytes),
        (ACVP_RECORDS, ACVP_PARTIAL_BYTE_RECORDS)
    );
}
