//! Known-answer tests for ARIA: RFC 5794 Appendix A, for each key size.
//! Wycheproof's ARIA files run in camellia_aria_wycheproof.rs.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aria, BLOCK_SIZE};
use oxi_ssl_conformance::kat::{self, Record};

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

#[test]
fn aria_matches_rfc_5794_appendix_a() {
    let records = kat::load("rfc-symm-ciphers/aria.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut lengths = Vec::new();
    for record in &records {
        let at = format!("line {}", record.line);
        let key = field(record, "key");
        let aria = Aria::new(&key).unwrap_or_else(|err| panic!("{err}"));
        let (pt, ct) = (block(&field(record, "pt")), block(&field(record, "ct")));
        let mut data = pt;
        aria.encrypt_block(&mut data);
        assert_eq!(data, ct, "{at}: encrypt");
        aria.decrypt_block(&mut data);
        assert_eq!(data, pt, "{at}: decrypt");
        lengths.push(key.len());
    }
    assert_eq!(lengths, [16, 24, 32]);
}
