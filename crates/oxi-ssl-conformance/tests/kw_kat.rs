//! Known-answer tests for AES key wrap, with and without padding: the NIST
//! ACVP AES-KW and AES-KWP sets (the first 6 tests of each group, forward and
//! inverse cipher, wrap and unwrap, with the unwraps that must fail),
//! Wycheproof's aes_wrap and aes_kwp files, and the examples of RFC 3394 and
//! RFC 5649; and for Triple-DES key wrap, the example of RFC 3217 under the
//! real SHA-1 checksum.

#![forbid(unsafe_code)]

use oxi_ssl::hash::{Digest, Sha1};
use oxi_ssl::symm::{Aes, AesKw, AesKwp, DES3_WRAP_IV, DesEde3, DesEde3Wrap, Error, cbc_decrypt};
use oxi_ssl_conformance::kat::{self, Record};

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn cipher(key: &[u8]) -> Aes {
    Aes::new(key).unwrap_or_else(|err| panic!("{err}"))
}

/// KW or KWP, with the cipher or the inverse cipher as the forward function.
enum Wrap {
    Kw(AesKw<Aes>),
    Kwp(AesKwp<Aes>),
}

impl Wrap {
    fn new(padded: bool, key: &[u8], inverse: bool) -> Self {
        let aes = cipher(key);
        match (padded, inverse) {
            (false, false) => Self::Kw(AesKw::new(aes)),
            (false, true) => Self::Kw(AesKw::new_inverse(aes)),
            (true, false) => Self::Kwp(AesKwp::new(aes)),
            (true, true) => Self::Kwp(AesKwp::new_inverse(aes)),
        }
    }

    fn wrap(&self, key_data: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Kw(kw) => kw.wrap(key_data),
            Self::Kwp(kwp) => kwp.wrap(key_data),
        }
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Kw(kw) => kw.unwrap(wrapped),
            Self::Kwp(kwp) => kwp.unwrap(wrapped),
        }
    }
}

/// (wraps, good unwraps, bad unwraps) checked in one ACVP file.
fn acvp(file: &str, padded: bool) -> (usize, usize, usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut counts = (0, 0, 0);
    for record in &records {
        let at = format!("{file} line {}: tcId {:?}", record.line, record.get("tcId"));
        let inverse = match record.get("kwCipher") {
            Some("cipher") => false,
            Some("inverse") => true,
            other => panic!("{at}: kwCipher {other:?}"),
        };
        let wrap = Wrap::new(padded, &field(record, "key"), inverse);
        let (pt, ct) = (field(record, "pt"), field(record, "ct"));
        match (record.get("direction"), record.get("testPassed")) {
            (Some("encrypt"), Some("true")) => {
                assert_eq!(wrap.wrap(&pt).as_ref(), Ok(&ct), "{at}");
                counts.0 += 1;
            }
            (Some("decrypt"), Some("true")) => {
                assert_eq!(wrap.unwrap(&ct).as_ref(), Ok(&pt), "{at}");
                counts.1 += 1;
            }
            (Some("decrypt"), Some("false")) => {
                assert_eq!(wrap.unwrap(&ct), Err(Error::AuthenticationFailed), "{at}");
                counts.2 += 1;
            }
            other => panic!("{at}: {other:?}"),
        }
    }
    counts
}

#[test]
fn acvp_aes_kw() {
    assert_eq!(acvp("acvp/aes-kw.kat", false), (216, 176, 40));
}

#[test]
fn acvp_aes_kwp() {
    assert_eq!(acvp("acvp/aes-kwp.kat", true), (216, 164, 52));
}

/// (valid, invalid, acceptable) records of one Wycheproof file. A valid
/// record must wrap to its ciphertext and unwrap back. An invalid one must
/// fail to unwrap, and its key data must fail to wrap when the reason is the
/// key data's length. The acceptable records of aes_wrap wrap an 8-byte key
/// by RFC 3394's single block cipher call, which SP 800-38F and OpenSSL
/// refuse, and oxi-ssl refuses too.
fn wycheproof(file: &str, padded: bool) -> (usize, usize, usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut counts = (0, 0, 0);
    for record in &records {
        let at = format!("{file} line {}: tcId {:?}", record.line, record.get("tcId"));
        let wrap = Wrap::new(padded, &field(record, "key"), false);
        let (msg, ct) = (field(record, "msg"), field(record, "ct"));
        let flags = record.get("flags").unwrap_or_default();
        match record.get("result") {
            Some("valid") => {
                assert_eq!(wrap.wrap(&msg).as_ref(), Ok(&ct), "{at}");
                assert_eq!(wrap.unwrap(&ct).as_ref(), Ok(&msg), "{at}");
                counts.0 += 1;
            }
            Some("invalid") => {
                assert!(wrap.unwrap(&ct).is_err(), "{at}");
                if flags.contains("WrongDataSize") || flags.contains("EmptyKey") {
                    assert_eq!(
                        wrap.wrap(&msg),
                        Err(Error::InvalidInputLength { len: msg.len() }),
                        "{at}"
                    );
                }
                counts.1 += 1;
            }
            Some("acceptable") => {
                assert!(flags.contains("ShortKey"), "{at}");
                assert_eq!(
                    wrap.wrap(&msg),
                    Err(Error::InvalidInputLength { len: 8 }),
                    "{at}"
                );
                assert_eq!(
                    wrap.unwrap(&ct),
                    Err(Error::InvalidInputLength { len: 16 }),
                    "{at}"
                );
                counts.2 += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    counts
}

#[test]
fn wycheproof_aes_wrap() {
    assert_eq!(wycheproof("wycheproof/aes_wrap.kat", false), (36, 126, 3));
}

#[test]
fn wycheproof_aes_kwp() {
    assert_eq!(wycheproof("wycheproof/aes_kwp.kat", true), (77, 177, 0));
}

#[test]
fn rfc_3394_examples() {
    let records = kat::load("rfc-aes-modes/rfc3394.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in &records {
        let at = format!("line {}", record.line);
        let kw = AesKw::new(cipher(&field(record, "kek")));
        let (key_data, ciphertext) = (field(record, "key_data"), field(record, "ciphertext"));
        assert_eq!(kw.wrap(&key_data).as_ref(), Ok(&ciphertext), "{at}");
        assert_eq!(kw.unwrap(&ciphertext).as_ref(), Ok(&key_data), "{at}");
    }
    assert_eq!(records.len(), 6);
}

#[test]
fn rfc_5649_examples() {
    let records = kat::load("rfc-aes-modes/rfc5649.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in &records {
        let at = format!("line {}", record.line);
        let kwp = AesKwp::new(cipher(&field(record, "kek")));
        let (key, wrapped) = (field(record, "key"), field(record, "wrap"));
        assert_eq!(kwp.wrap(&key).as_ref(), Ok(&wrapped), "{at}");
        assert_eq!(kwp.unwrap(&wrapped).as_ref(), Ok(&key), "{at}");
    }
    assert_eq!(records.len(), 2);
}

/// RFC 3217's key checksum: SHA-1's first 8 bytes.
fn sha1_checksum(key: &[u8], checksum: &mut [u8; 8]) {
    checksum.copy_from_slice(&Sha1::digest(key)[..8]);
}

/// RFC 3217 section 3.4: the checksum is SHA-1's, the wrap under the
/// example's IV is its RESULT, and undoing the outer pass gives TEMP2
/// reversed, IV first.
#[test]
fn rfc_3217_example() {
    let records = kat::load("rfc-symm-ciphers/des3-wrap.kat").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(records.len(), 1);
    for record in &records {
        let kek: [u8; 24] = field(record, "kek").try_into().expect("a 24-byte KEK");
        let iv: [u8; 8] = field(record, "iv").try_into().expect("an 8-byte IV");
        let (cek, result) = (field(record, "cek"), field(record, "result"));
        let mut icv = [0u8; 8];
        sha1_checksum(&cek, &mut icv);
        assert_eq!(icv.to_vec(), field(record, "icv"));
        let wrap = DesEde3Wrap::new(&kek, sha1_checksum);
        assert_eq!(wrap.wrap(&cek, &iv).as_ref(), Ok(&result));
        assert_eq!(wrap.unwrap(&result).as_ref(), Ok(&cek));
        let mut temp2 = cbc_decrypt(
            &DesEde3::new(&kek),
            &DES3_WRAP_IV,
            &result,
            oxi_ssl::symm::Padding::None,
        )
        .expect("whole blocks");
        temp2.reverse();
        assert_eq!(temp2[..8], iv);
        let mut tampered = result.clone();
        tampered[39] ^= 1;
        assert_eq!(wrap.unwrap(&tampered), Err(Error::AuthenticationFailed));
    }
}
