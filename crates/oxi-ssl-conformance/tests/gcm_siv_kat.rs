//! Known-answer tests for AES-GCM-SIV (RFC 8452): the NIST ACVP AES-GCM-SIV
//! set (every test; 128-bit keys only), Wycheproof's aes_gcm_siv file
//! (128- and 256-bit keys), and every example of RFC 8452 appendix C, the
//! counter wrap tests of C.3 included.
//!
//! No vector exists for OpenSSL's AES-192-GCM-SIV, and `enc` does no AEAD,
//! so the 192-bit variant has round-trip tests only (in the library).

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aead, Aes128GcmSiv, Aes256GcmSiv, Error, Tag};
use oxi_ssl_conformance::kat::{self, Record};

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

/// Seal and open under a 16- or 32-byte key.
enum Siv {
    Aes128(Aes128GcmSiv),
    Aes256(Aes256GcmSiv),
}

impl Siv {
    fn new(key: &[u8]) -> Self {
        if let Ok(key) = <&[u8; 16]>::try_from(key) {
            Self::Aes128(Aes128GcmSiv::new(key))
        } else if let Ok(key) = <&[u8; 32]>::try_from(key) {
            Self::Aes256(Aes256GcmSiv::new(key))
        } else {
            panic!("a {}-byte GCM-SIV key", key.len())
        }
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Aes128(siv) => siv.seal(nonce, aad, plaintext),
            Self::Aes256(siv) => siv.seal(nonce, aad, plaintext),
        }
    }

    /// Open `sealed`, the ciphertext with the tag appended; on failure,
    /// check that the buffer was zeroed.
    fn open(&self, nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let split = sealed
            .len()
            .checked_sub(16)
            .ok_or(Error::AuthenticationFailed)?;
        let (ct, tag) = sealed.split_at(split);
        let tag = Tag::from(<[u8; 16]>::try_from(tag).expect("16 bytes"));
        let mut buffer = ct.to_vec();
        let result = match self {
            Self::Aes128(siv) => siv.open_in_place_detached(nonce, aad, &mut buffer, &tag),
            Self::Aes256(siv) => siv.open_in_place_detached(nonce, aad, &mut buffer, &tag),
        };
        if result.is_err() {
            assert!(buffer.iter().all(|&byte| byte == 0), "the buffer is zeroed");
        }
        result.map(|()| buffer)
    }
}

#[test]
fn acvp_aes_gcm_siv() {
    let records = kat::load("acvp/aes-gcm-siv.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut counts = (0, 0, 0);
    for record in &records {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let siv = Siv::new(&field(record, "key"));
        let (iv, aad, pt, ct) = (
            field(record, "iv"),
            field(record, "aad"),
            field(record, "pt"),
            field(record, "ct"),
        );
        match (record.get("direction"), record.get("testPassed")) {
            (Some("encrypt"), Some("true")) => {
                assert_eq!(siv.seal(&iv, &aad, &pt), Ok(ct), "{at}");
                counts.0 += 1;
            }
            (Some("decrypt"), Some("true")) => {
                assert_eq!(siv.open(&iv, &aad, &ct), Ok(pt), "{at}");
                counts.1 += 1;
            }
            (Some("decrypt"), Some("false")) => {
                assert_eq!(
                    siv.open(&iv, &aad, &ct),
                    Err(Error::AuthenticationFailed),
                    "{at}"
                );
                counts.2 += 1;
            }
            other => panic!("{at}: {other:?}"),
        }
    }
    assert_eq!(counts, (60, 47, 13));
}

#[test]
fn wycheproof_aes_gcm_siv() {
    let records = kat::load("wycheproof/aes_gcm_siv.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut counts = (0, 0);
    for record in &records {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let siv = Siv::new(&field(record, "key"));
        let (iv, aad, msg) = (
            field(record, "iv"),
            field(record, "aad"),
            field(record, "msg"),
        );
        let mut sealed = field(record, "ct");
        sealed.extend_from_slice(&field(record, "tag"));
        match record.get("result") {
            Some("valid") => {
                assert_eq!(siv.seal(&iv, &aad, &msg).as_ref(), Ok(&sealed), "{at}");
                assert_eq!(siv.open(&iv, &aad, &sealed), Ok(msg), "{at}");
                counts.0 += 1;
            }
            Some("invalid") => {
                assert_eq!(
                    siv.open(&iv, &aad, &sealed),
                    Err(Error::AuthenticationFailed),
                    "{at}"
                );
                counts.1 += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    assert_eq!(counts, (136, 66));
}

#[test]
fn rfc_8452_examples() {
    let records = kat::load("rfc-aes-modes/rfc8452.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in &records {
        let at = format!("line {}", record.line);
        let siv = Siv::new(&field(record, "key"));
        let (nonce, aad, plaintext) = (
            field(record, "nonce"),
            field(record, "aad"),
            field(record, "plaintext"),
        );
        let result = field(record, "result");
        assert_eq!(
            siv.seal(&nonce, &aad, &plaintext).as_ref(),
            Ok(&result),
            "{at}"
        );
        assert_eq!(siv.open(&nonce, &aad, &result), Ok(plaintext), "{at}");
    }
    assert_eq!(records.len(), 50);
}
