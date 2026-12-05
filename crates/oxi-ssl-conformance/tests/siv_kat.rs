//! Known-answer tests for AES-SIV (RFC 5297) with 256-, 384-, and 512-bit
//! keys: Wycheproof's aes_siv_cmac file (deterministic, one associated data
//! component), its aead_aes_siv_cmac file (nonce-based: the associated data,
//! then the nonce), and the two examples of RFC 5297 appendix A.
//!
//! oxi-ssl returns the synthetic IV V apart from the ciphertext, as OpenSSL
//! does; the vectors write V || C, so the tests split it.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, AesSiv, Error, Tag};
use oxi_ssl_conformance::kat::{self, Record};

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

/// SIV under a key of 32, 48, or 64 bytes: the first half keys S2V.
fn siv(key: &[u8]) -> AesSiv<Aes> {
    let (mac, ctr) = key.split_at(key.len() / 2);
    let aes = |half: &[u8]| Aes::new(half).unwrap_or_else(|err| panic!("{err}"));
    AesSiv::with_ciphers(aes(mac), aes(ctr))
}

/// Check one record whose output is `v_and_c` = V || C: a valid one must
/// encrypt to it and decrypt back, an invalid one must fail to decrypt and
/// leave zeros.
fn check(at: &str, key: &[u8], ad: &[&[u8]], plaintext: &[u8], v_and_c: &[u8], valid: bool) {
    let siv = siv(key);
    if valid {
        let mut buffer = plaintext.to_vec();
        let tag = siv
            .encrypt_in_place_detached(ad, &mut buffer)
            .expect("encrypt");
        let mut sealed = tag.as_bytes().to_vec();
        sealed.extend_from_slice(&buffer);
        assert_eq!(sealed, v_and_c, "{at}: encrypt");
    }
    let Some((v, c)) = v_and_c.split_first_chunk::<16>() else {
        assert!(!valid, "{at}: no synthetic IV");
        return;
    };
    let mut buffer = c.to_vec();
    let result = siv.decrypt_in_place_detached(ad, &mut buffer, &Tag::from(*v));
    if valid {
        assert_eq!(result, Ok(()), "{at}: decrypt");
        assert_eq!(buffer, plaintext, "{at}: decrypt");
    } else {
        assert_eq!(result, Err(Error::AuthenticationFailed), "{at}");
        assert!(buffer.iter().all(|&byte| byte == 0), "{at}: zeroed");
    }
}

fn wycheproof(file: &str, nonce_based: bool) -> (usize, usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut counts = (0, 0);
    for record in &records {
        let at = format!("{file} line {}: tcId {:?}", record.line, record.get("tcId"));
        let valid = match record.get("result") {
            Some("valid") => true,
            Some("invalid") => false,
            other => panic!("{at}: result {other:?}"),
        };
        let aad = field(record, "aad");
        let mut v_and_c = field(record, "ct");
        let (nonce, ad): (Vec<u8>, Vec<&[u8]>);
        if nonce_based {
            nonce = field(record, "iv");
            ad = vec![&aad, &nonce];
            let mut joined = field(record, "tag");
            joined.extend_from_slice(&v_and_c);
            v_and_c = joined;
        } else {
            ad = vec![&aad];
        }
        check(
            &at,
            &field(record, "key"),
            &ad,
            &field(record, "msg"),
            &v_and_c,
            valid,
        );
        if valid {
            counts.0 += 1;
        } else {
            counts.1 += 1;
        }
    }
    counts
}

#[test]
fn wycheproof_aes_siv_cmac() {
    assert_eq!(wycheproof("wycheproof/aes_siv_cmac.kat", false), (118, 324));
}

#[test]
fn wycheproof_aead_aes_siv_cmac() {
    assert_eq!(
        wycheproof("wycheproof/aead_aes_siv_cmac.kat", true),
        (252, 648)
    );
}

#[test]
fn rfc_5297_examples() {
    let records = kat::load("rfc-aes-modes/rfc5297.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in &records {
        let count = usize::try_from(record.number("ad_count").expect("ad_count")).expect("count");
        let components: Vec<Vec<u8>> = (0..count)
            .map(|i| field(record, &format!("ad.{i}")))
            .collect();
        let ad: Vec<&[u8]> = components.iter().map(Vec::as_slice).collect();
        let at = format!("line {}", record.line);
        check(
            &at,
            &field(record, "key"),
            &ad,
            &field(record, "plaintext"),
            &field(record, "output"),
            true,
        );
    }
    assert_eq!(records.len(), 2);
}
