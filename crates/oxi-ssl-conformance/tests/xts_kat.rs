//! Known-answer tests for XTS-AES-128 and XTS-AES-256: the NIST ACVP
//! AES-XTS 1.0 set (the first 2 tests of each group) and 2.0 set (the first
//! 8), and Wycheproof's aes_xts file.
//!
//! ACVP gives payloads and data units in bits, and most end inside a byte;
//! IEEE 1619 allows that, OpenSSL and oxi-ssl take whole bytes, so those
//! records are counted and skipped, and so are the records with several
//! data units, none of whose kept records is whole bytes. Wycheproof's
//! 384-bit keys are XTS with AES-192, which OpenSSL does not offer.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes128Xts, Aes256Xts, BLOCK_SIZE, Error};
use oxi_ssl_conformance::kat::{self, Record};

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

/// Encrypt or decrypt one data unit under a 32- or 64-byte key.
fn run(key: &[u8], tweak: &[u8; BLOCK_SIZE], decrypt: bool, data: &mut [u8]) -> Result<(), Error> {
    if let Ok(key) = <&[u8; 32]>::try_from(key) {
        let xts = Aes128Xts::new(key)?;
        if decrypt {
            xts.decrypt(tweak, data)
        } else {
            xts.encrypt(tweak, data)
        }
    } else if let Ok(key) = <&[u8; 64]>::try_from(key) {
        let xts = Aes256Xts::new(key)?;
        if decrypt {
            xts.decrypt(tweak, data)
        } else {
            xts.encrypt(tweak, data)
        }
    } else {
        panic!("a {}-byte XTS key", key.len())
    }
}

/// (checked, skipped) records of one ACVP file.
fn acvp(file: &str) -> (usize, usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut counts = (0, 0);
    for record in &records {
        let at = format!("{file} line {}: tcId {:?}", record.line, record.get("tcId"));
        let bits = record.number("payloadLen").expect("payloadLen");
        let unit = record.number("dataUnitLen").unwrap_or(bits);
        if bits % 8 != 0 || unit != bits {
            counts.1 += 1;
            continue;
        }
        let tweak: [u8; BLOCK_SIZE] = field(record, "tweakValue")
            .try_into()
            .expect("16-byte tweak");
        let (pt, ct) = (field(record, "pt"), field(record, "ct"));
        let (mut data, expected, decrypt) = match record.get("direction") {
            Some("encrypt") => (pt, ct, false),
            Some("decrypt") => (ct, pt, true),
            other => panic!("{at}: direction {other:?}"),
        };
        run(&field(record, "key"), &tweak, decrypt, &mut data)
            .unwrap_or_else(|err| panic!("{at}: {err}"));
        assert_eq!(data, expected, "{at}");
        counts.0 += 1;
    }
    counts
}

#[test]
fn acvp_aes_xts_1_0() {
    assert_eq!(acvp("acvp/aes-xts-1.0.kat"), (52, 28));
}

#[test]
fn acvp_aes_xts_2_0() {
    assert_eq!(acvp("acvp/aes-xts-2.0.kat"), (13, 115));
}

/// Wycheproof's IVs are the tweak's low bytes: a sector number shorter than
/// 16 bytes, little-endian, so it is padded with zeros on the right.
#[test]
fn wycheproof_aes_xts() {
    let records = kat::load("wycheproof/aes_xts.kat").unwrap_or_else(|err| panic!("{err}"));
    let (mut checked, mut aes_192) = (0, 0);
    for record in &records {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        assert_eq!(record.get("result"), Some("valid"), "{at}");
        let key = field(record, "key");
        if key.len() == 48 {
            aes_192 += 1;
            continue;
        }
        let iv = field(record, "iv");
        let mut tweak = [0u8; BLOCK_SIZE];
        tweak[..iv.len()].copy_from_slice(&iv);
        let (msg, ct) = (field(record, "msg"), field(record, "ct"));
        let mut data = msg.clone();
        run(&key, &tweak, false, &mut data).unwrap_or_else(|err| panic!("{at}: {err}"));
        assert_eq!(data, ct, "{at}");
        run(&key, &tweak, true, &mut data).unwrap_or_else(|err| panic!("{at}: {err}"));
        assert_eq!(data, msg, "{at}");
        checked += 1;
    }
    assert_eq!((checked, aes_192), (82, 41));
}
