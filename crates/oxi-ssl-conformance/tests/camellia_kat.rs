//! Known-answer tests for Camellia: the designers' known-answer tests
//! (NTT's t_camellia.txt, 1280 per key size), RFC 3713 Appendix A, and the
//! Camellia-CTR and Camellia-CCM test vectors of RFC 5528 §4, run through
//! `Ctr` and `AesCcm` over Camellia.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{AesCcm, BLOCK_SIZE, Camellia, Ctr};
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

fn cipher(record: &Record) -> Camellia {
    Camellia::new(&field(record, "key")).unwrap_or_else(|err| panic!("{err}"))
}

/// Every record's single block, encrypted and decrypted; the count by key
/// length.
fn single_blocks(file: &str) -> [usize; 3] {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut counts = [0; 3];
    for record in &records {
        let at = format!("{file} line {}", record.line);
        let camellia = cipher(record);
        let (pt, ct) = (block(&field(record, "pt")), block(&field(record, "ct")));
        let mut data = pt;
        camellia.encrypt_block(&mut data);
        assert_eq!(data, ct, "{at}: encrypt");
        camellia.decrypt_block(&mut data);
        assert_eq!(data, pt, "{at}: decrypt");
        counts[field(record, "key").len() / 8 - 2] += 1;
    }
    counts
}

#[test]
fn camellia_matches_the_designers_known_answers() {
    assert_eq!(single_blocks("camellia/t_camellia.kat"), [1280, 1280, 1280]);
}

#[test]
fn camellia_matches_rfc_3713_appendix_a() {
    assert_eq!(single_blocks("rfc-symm-ciphers/camellia.kat"), [1, 1, 1]);
}

#[test]
fn camellia_ctr_matches_rfc_5528() {
    let records =
        kat::load("rfc-symm-ciphers/camellia-ctr.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in &records {
        let at = format!("line {}", record.line);
        let counter = block(&field(record, "counter"));
        let mut data = field(record, "pt");
        Ctr::new(cipher(record), &counter).apply_keystream(&mut data);
        assert_eq!(data, field(record, "ct"), "{at}");
    }
    assert_eq!(records.len(), 9);
}

#[test]
fn camellia_ccm_matches_rfc_5528() {
    let records =
        kat::load("rfc-symm-ciphers/camellia-ccm.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in &records {
        let at = format!("line {}", record.line);
        let ccm = AesCcm::with_cipher(cipher(record));
        let (nonce, aad) = (field(record, "nonce"), field(record, "aad"));
        let (pt, ct, tag) = (
            field(record, "pt"),
            field(record, "ct"),
            field(record, "tag"),
        );
        let mut buffer = pt.clone();
        let mut computed = vec![0; tag.len()];
        ccm.encrypt_in_place_detached(&nonce, &aad, &mut buffer, &mut computed)
            .unwrap_or_else(|err| panic!("{at}: {err}"));
        assert_eq!((&buffer, &computed), (&ct, &tag), "{at}");
        ccm.decrypt_in_place_detached(&nonce, &aad, &mut buffer, &tag)
            .unwrap_or_else(|err| panic!("{at}: {err}"));
        assert_eq!(buffer, pt, "{at}");
        let mut forged = tag.clone();
        forged[0] ^= 1;
        assert!(
            ccm.decrypt_in_place_detached(&nonce, &aad, &mut buffer, &forged)
                .is_err()
        );
    }
    assert_eq!(records.len(), 24);
}
