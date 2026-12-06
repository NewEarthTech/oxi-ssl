//! Wycheproof's ARIA and Camellia files, every test: CBC with PKCS#7
//! padding, GCM (ARIA), CCM, CMAC, and key wrap with and without padding
//! (KWP for ARIA). OpenSSL offers ARIA in CBC, GCM, and CCM and Camellia in
//! CBC; the other files run the generic modes over these ciphers.
//!
//! Each test checks the result Wycheproof gives it: a valid test must give
//! its output both ways, and an invalid one must be refused with the error
//! its flags name. The counts per result are asserted as literals.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{
    AesCcm, AesGcm, AesKw, AesKwp, Aria, BLOCK_SIZE, BlockCipher, Camellia, Cmac, Error, Padding,
    cbc_decrypt, cbc_encrypt,
};
use oxi_ssl_conformance::kat::{self, Record};

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn load(file: &str) -> Vec<Record> {
    kat::load(file).unwrap_or_else(|err| panic!("{err}"))
}

fn at(file: &str, record: &Record) -> String {
    format!("{file} line {}: tcId {:?}", record.line, record.get("tcId"))
}

/// (valid, invalid) counts of a CBC-PKCS5 file. A valid test encrypts its
/// message to its ciphertext and back; an invalid one has bad padding.
fn cbc<C: BlockCipher>(file: &str, new: fn(&[u8]) -> Result<C, Error>) -> (usize, usize) {
    let mut counts = (0, 0);
    for record in &load(file) {
        let at = at(file, record);
        let cipher = new(&field(record, "key")).unwrap_or_else(|err| panic!("{at}: {err}"));
        let iv: [u8; BLOCK_SIZE] = field(record, "iv").try_into().expect("16-byte IV");
        let (msg, ct) = (field(record, "msg"), field(record, "ct"));
        match record.get("result") {
            Some("valid") => {
                assert_eq!(
                    cbc_encrypt(&cipher, &iv, &msg, Padding::Pkcs7).as_ref(),
                    Ok(&ct),
                    "{at}"
                );
                assert_eq!(
                    cbc_decrypt(&cipher, &iv, &ct, Padding::Pkcs7),
                    Ok(msg),
                    "{at}"
                );
                counts.0 += 1;
            }
            Some("invalid") => {
                assert_eq!(
                    cbc_decrypt(&cipher, &iv, &ct, Padding::Pkcs7),
                    Err(Error::InvalidPadding),
                    "{at}"
                );
                counts.1 += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    counts
}

/// (valid, modified tag, empty IV) counts of a GCM file.
fn gcm<C: BlockCipher>(file: &str, new: fn(&[u8]) -> Result<C, Error>) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    for record in &load(file) {
        let at = at(file, record);
        let gcm =
            AesGcm::with_cipher(new(&field(record, "key")).unwrap_or_else(|err| panic!("{err}")));
        let (iv, aad, msg, ct, tag) = (
            field(record, "iv"),
            field(record, "aad"),
            field(record, "msg"),
            field(record, "ct"),
            field(record, "tag"),
        );
        let mut opened = ct.clone();
        let open = gcm.decrypt_in_place_detached(&iv, &aad, &mut opened, &tag);
        match record.get("result") {
            Some("valid") => {
                assert_eq!(open, Ok(()), "{at}");
                assert_eq!(opened, msg, "{at}: plaintext");
                let mut sealed = msg;
                let computed = gcm
                    .encrypt_in_place_detached(&iv, &aad, &mut sealed)
                    .unwrap_or_else(|err| panic!("{at}: {err}"));
                assert_eq!(sealed, ct, "{at}: ciphertext");
                assert_eq!(computed.as_bytes()[..tag.len()], tag, "{at}: tag");
                counts.0 += 1;
            }
            Some("invalid") if iv.is_empty() => {
                assert_eq!(open, Err(Error::InvalidNonceLength { len: 0 }), "{at}");
                counts.2 += 1;
            }
            Some("invalid") => {
                assert_eq!(open, Err(Error::AuthenticationFailed), "{at}");
                assert!(opened.iter().all(|&b| b == 0), "{at}: buffer not zeroed");
                counts.1 += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    counts
}

/// (valid, refused size, modified tag) counts of a CCM file.
fn ccm<C: BlockCipher>(file: &str, new: fn(&[u8]) -> Result<C, Error>) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    for record in &load(file) {
        let at = at(file, record);
        let ccm =
            AesCcm::with_cipher(new(&field(record, "key")).unwrap_or_else(|err| panic!("{err}")));
        let (iv, aad, msg, ct, tag) = (
            field(record, "iv"),
            field(record, "aad"),
            field(record, "msg"),
            field(record, "ct"),
            field(record, "tag"),
        );
        let flags = record.get("flags").unwrap_or_default();
        let mut opened = ct.clone();
        let open = ccm.decrypt_in_place_detached(&iv, &aad, &mut opened, &tag);
        match record.get("result") {
            Some("valid") => {
                assert_eq!(open, Ok(()), "{at}");
                assert_eq!(opened, msg, "{at}");
                let mut sealed = msg;
                let mut computed = vec![0; tag.len()];
                ccm.encrypt_in_place_detached(&iv, &aad, &mut sealed, &mut computed)
                    .unwrap_or_else(|err| panic!("{at}: {err}"));
                assert_eq!((sealed, computed), (ct, tag), "{at}");
                counts.0 += 1;
            }
            Some("invalid") if flags.contains("InvalidNonceSize") => {
                assert_eq!(
                    open,
                    Err(Error::InvalidNonceLength { len: iv.len() }),
                    "{at}"
                );
                counts.1 += 1;
            }
            Some("invalid")
                if flags.contains("InvalidTagSize") || flags.contains("InsecureTagSize") =>
            {
                assert_eq!(
                    open,
                    Err(Error::InvalidTagLength { len: tag.len() }),
                    "{at}"
                );
                counts.1 += 1;
            }
            Some("invalid") => {
                assert!(flags.contains("ModifiedTag"), "{at}: {flags}");
                assert_eq!(open, Err(Error::AuthenticationFailed), "{at}");
                counts.2 += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    counts
}

/// (valid, invalid, bad key size) counts of a CMAC file. A tag shorter than
/// 16 bytes is the first bytes of the full one.
fn cmac<C: BlockCipher>(file: &str, new: fn(&[u8]) -> Result<C, Error>) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    for record in &load(file) {
        let at = at(file, record);
        let Ok(cipher) = new(&field(record, "key")) else {
            assert_eq!(record.get("result"), Some("invalid"), "{at}");
            assert!(
                record
                    .get("flags")
                    .unwrap_or_default()
                    .contains("InvalidKeySize"),
                "{at}"
            );
            counts.2 += 1;
            continue;
        };
        let mut mac = Cmac::new(cipher);
        mac.update(&field(record, "msg"));
        let mut computed = [0u8; 16];
        mac.finalize_into(&mut computed);
        let tag = field(record, "tag");
        let matches = !tag.is_empty() && computed.starts_with(&tag);
        match record.get("result") {
            Some("valid") => {
                assert!(matches, "{at}");
                counts.0 += 1;
            }
            Some("invalid") => {
                assert!(!matches, "{at}");
                counts.1 += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    counts
}

/// (valid, invalid, acceptable) counts of a key wrap file, with or without
/// padding. As in kw_kat.rs, the "acceptable" tests wrap an 8-byte key by
/// RFC 3394's single block cipher call, which SP 800-38F and OpenSSL refuse.
fn wrap<C: BlockCipher>(
    file: &str,
    padded: bool,
    new: fn(&[u8]) -> Result<C, Error>,
) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    for record in &load(file) {
        let at = at(file, record);
        let cipher = new(&field(record, "key")).unwrap_or_else(|err| panic!("{err}"));
        let (msg, ct) = (field(record, "msg"), field(record, "ct"));
        let (wrapped, unwrapped) = if padded {
            let kwp = AesKwp::new(cipher);
            (kwp.wrap(&msg), kwp.unwrap(&ct))
        } else {
            let kw = AesKw::new(cipher);
            (kw.wrap(&msg), kw.unwrap(&ct))
        };
        let flags = record.get("flags").unwrap_or_default();
        match record.get("result") {
            Some("valid") => {
                assert_eq!(wrapped.as_ref(), Ok(&ct), "{at}");
                assert_eq!(unwrapped, Ok(msg), "{at}");
                counts.0 += 1;
            }
            Some("invalid") => {
                assert!(unwrapped.is_err(), "{at}");
                if flags.contains("WrongDataSize") || flags.contains("EmptyKey") {
                    assert_eq!(
                        wrapped,
                        Err(Error::InvalidInputLength { len: msg.len() }),
                        "{at}"
                    );
                }
                counts.1 += 1;
            }
            Some("acceptable") => {
                assert!(flags.contains("ShortKey"), "{at}");
                assert_eq!(wrapped, Err(Error::InvalidInputLength { len: 8 }), "{at}");
                counts.2 += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    counts
}

#[test]
fn wycheproof_aria_cbc_pkcs5() {
    assert_eq!(cbc("wycheproof/aria_cbc_pkcs5.kat", Aria::new), (72, 144));
}

#[test]
fn wycheproof_camellia_cbc_pkcs5() {
    assert_eq!(
        cbc("wycheproof/camellia_cbc_pkcs5.kat", Camellia::new),
        (72, 144)
    );
}

#[test]
fn wycheproof_aria_gcm() {
    assert_eq!(gcm("wycheproof/aria_gcm.kat", Aria::new), (224, 81, 6));
}

#[test]
fn wycheproof_aria_ccm() {
    assert_eq!(ccm("wycheproof/aria_ccm.kat", Aria::new), (405, 66, 81));
}

#[test]
fn wycheproof_camellia_ccm() {
    assert_eq!(
        ccm("wycheproof/camellia_ccm.kat", Camellia::new),
        (405, 66, 81)
    );
}

#[test]
fn wycheproof_aria_cmac() {
    assert_eq!(cmac("wycheproof/aria_cmac.kat", Aria::new), (63, 243, 5));
}

#[test]
fn wycheproof_camellia_cmac() {
    assert_eq!(
        cmac("wycheproof/camellia_cmac.kat", Camellia::new),
        (63, 243, 5)
    );
}

#[test]
fn wycheproof_aria_wrap() {
    assert_eq!(
        wrap("wycheproof/aria_wrap.kat", false, Aria::new),
        (30, 126, 3)
    );
}

#[test]
fn wycheproof_camellia_wrap() {
    assert_eq!(
        wrap("wycheproof/camellia_wrap.kat", false, Camellia::new),
        (30, 126, 3)
    );
}

#[test]
fn wycheproof_aria_kwp() {
    assert_eq!(
        wrap("wycheproof/aria_kwp.kat", true, Aria::new),
        (75, 177, 0)
    );
}
