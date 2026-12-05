//! Known-answer tests for AES-OCB: the examples of RFC 7253 appendix A (the
//! sixteen with a 128-bit tag, the one with a 96-bit tag), and its iterated
//! test, which runs 385 encryptions per key size and tag length (128, 96,
//! and 64 bits) and checks the tag of their concatenation. Wycheproof has no
//! OCB file at the pinned commit, and `enc` does no AEAD, so these are the
//! known answers OCB has.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, AesOcb, Error};
use oxi_ssl_conformance::kat::{self, Record};

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn ocb(key: &[u8]) -> AesOcb<Aes> {
    AesOcb::with_cipher(Aes::new(key).unwrap_or_else(|err| panic!("{err}")))
}

/// OCB-ENCRYPT(K, N, A, P): the ciphertext with the tag appended.
fn encrypt(
    ocb: &AesOcb<Aes>,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Vec<u8> {
    let mut buffer = plaintext.to_vec();
    let mut tag = vec![0; tag_len];
    ocb.encrypt_in_place_detached(nonce, aad, &mut buffer, &mut tag)
        .expect("valid lengths");
    buffer.extend_from_slice(&tag);
    buffer
}

#[test]
fn rfc_7253_examples() {
    let records = kat::load("rfc-aes-modes/rfc7253.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in records.iter().filter(|r| r.get("nonce").is_some()) {
        let at = format!("line {}", record.line);
        let ocb = ocb(&field(record, "key"));
        let tag_len =
            usize::try_from(record.number("taglen").expect("taglen") / 8).expect("length");
        let (nonce, aad, plaintext) = (
            field(record, "nonce"),
            field(record, "aad"),
            field(record, "plaintext"),
        );
        let sealed = field(record, "ciphertext");
        assert_eq!(
            encrypt(&ocb, &nonce, &aad, &plaintext, tag_len),
            sealed,
            "{at}"
        );
        let (ciphertext, tag) = sealed.split_at(plaintext.len());
        let mut buffer = ciphertext.to_vec();
        ocb.decrypt_in_place_detached(&nonce, &aad, &mut buffer, tag)
            .unwrap_or_else(|err| panic!("{at}: {err}"));
        assert_eq!(buffer, plaintext, "{at}");
        let mut forged = tag.to_vec();
        forged[0] ^= 0x80;
        let mut buffer = ciphertext.to_vec();
        assert_eq!(
            ocb.decrypt_in_place_detached(&nonce, &aad, &mut buffer, &forged),
            Err(Error::AuthenticationFailed),
            "{at}"
        );
        checked += 1;
    }
    assert_eq!(checked, 17);
}

/// num2str(x, 96): x as a 12-byte big-endian string.
fn nonce(x: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; 4];
    bytes.extend_from_slice(&x.to_be_bytes());
    bytes
}

/// RFC 7253 appendix A's iterated test for one key length and tag length.
fn iterated(key_len: usize, tag_len: usize) -> Vec<u8> {
    let mut key = vec![0u8; key_len];
    key[key_len - 1] = (8 * tag_len) as u8;
    let ocb = ocb(&key);
    let mut c = Vec::new();
    for i in 0..128u64 {
        // zeros(8i) is 8i bits: i bytes.
        let s = vec![0u8; i as usize];
        c.extend(encrypt(&ocb, &nonce(3 * i + 1), &s, &s, tag_len));
        c.extend(encrypt(&ocb, &nonce(3 * i + 2), &[], &s, tag_len));
        c.extend(encrypt(&ocb, &nonce(3 * i + 3), &s, &[], tag_len));
    }
    encrypt(&ocb, &nonce(385), &c, &[], tag_len)
}

#[test]
fn rfc_7253_iterated_test() {
    let records = kat::load("rfc-aes-modes/rfc7253.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in records.iter().filter(|r| r.get("output").is_some()) {
        let key_len =
            usize::try_from(record.number("keylen").expect("keylen") / 8).expect("length");
        let tag_len =
            usize::try_from(record.number("taglen").expect("taglen") / 8).expect("length");
        assert_eq!(
            iterated(key_len, tag_len),
            field(record, "output"),
            "line {}",
            record.line
        );
        checked += 1;
    }
    assert_eq!(checked, 9);
}
