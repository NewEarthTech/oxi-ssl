//! Known-answer tests for AES-CCM: the NIST ACVP AES-CCM set (the first 2
//! tests of each group: every nonce length from 7 to 13 bytes, every tag
//! length, associated data and payloads of many lengths, and decryptions
//! that must fail) and Wycheproof's aes_ccm file, whose nonces and tags of
//! lengths SP 800-38C does not allow must be refused.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, AesCcm, Error};
use oxi_ssl_conformance::kat::{self, Record};

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn ccm(key: &[u8]) -> AesCcm<Aes> {
    AesCcm::with_cipher(Aes::new(key).unwrap_or_else(|err| panic!("{err}")))
}

/// Encrypt `pt`; the ciphertext with the tag appended.
fn seal(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8], tag_len: usize) -> Result<Vec<u8>, Error> {
    let mut buffer = pt.to_vec();
    let mut tag = vec![0; tag_len];
    ccm(key).encrypt_in_place_detached(nonce, aad, &mut buffer, &mut tag)?;
    buffer.extend_from_slice(&tag);
    Ok(buffer)
}

/// Decrypt a ciphertext with its tag appended; on failure, check that the
/// buffer was zeroed.
fn open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
    tag_len: usize,
) -> Result<Vec<u8>, Error> {
    let split = sealed
        .len()
        .checked_sub(tag_len)
        .ok_or(Error::AuthenticationFailed)?;
    let (ct, tag) = sealed.split_at(split);
    let mut buffer = ct.to_vec();
    let result = ccm(key).decrypt_in_place_detached(nonce, aad, &mut buffer, tag);
    if result == Err(Error::AuthenticationFailed) {
        assert!(buffer.iter().all(|&byte| byte == 0), "the buffer is zeroed");
    }
    result.map(|()| buffer)
}

#[test]
fn acvp_aes_ccm() {
    let records = kat::load("acvp/aes-ccm.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut counts = (0, 0, 0);
    for record in &records {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let key = field(record, "key");
        let (iv, aad, pt, ct) = (
            field(record, "iv"),
            field(record, "aad"),
            field(record, "pt"),
            field(record, "ct"),
        );
        let tag_len =
            usize::try_from(record.number("tagLen").expect("tagLen") / 8).expect("length");
        assert_eq!(
            iv.len() as u64 * 8,
            record.number("ivLen").expect("ivLen"),
            "{at}"
        );
        match (record.get("direction"), record.get("testPassed")) {
            (Some("encrypt"), Some("true")) => {
                assert_eq!(seal(&key, &iv, &aad, &pt, tag_len), Ok(ct), "{at}");
                counts.0 += 1;
            }
            (Some("decrypt"), Some("true")) => {
                assert_eq!(open(&key, &iv, &aad, &ct, tag_len), Ok(pt), "{at}");
                counts.1 += 1;
            }
            (Some("decrypt"), Some("false")) => {
                assert_eq!(
                    open(&key, &iv, &aad, &ct, tag_len),
                    Err(Error::AuthenticationFailed),
                    "{at}"
                );
                counts.2 += 1;
            }
            other => panic!("{at}: {other:?}"),
        }
    }
    assert_eq!(counts, (486, 906, 270));
}

#[test]
fn wycheproof_aes_ccm() {
    let records = kat::load("wycheproof/aes_ccm.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut counts = (0, 0, 0);
    for record in &records {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let key = field(record, "key");
        let (iv, aad, msg) = (
            field(record, "iv"),
            field(record, "aad"),
            field(record, "msg"),
        );
        let mut sealed = field(record, "ct");
        let tag = field(record, "tag");
        sealed.extend_from_slice(&tag);
        let flags = record.get("flags").unwrap_or_default();
        match record.get("result") {
            Some("valid") => {
                assert_eq!(
                    seal(&key, &iv, &aad, &msg, tag.len()).as_ref(),
                    Ok(&sealed),
                    "{at}"
                );
                assert_eq!(open(&key, &iv, &aad, &sealed, tag.len()), Ok(msg), "{at}");
                counts.0 += 1;
            }
            Some("invalid")
                if flags.contains("InvalidNonceSize") || flags.contains("CVE-2017-18330") =>
            {
                let refused = Err(Error::InvalidNonceLength { len: iv.len() });
                assert_eq!(seal(&key, &iv, &aad, &msg, 16), refused, "{at}");
                assert_eq!(open(&key, &iv, &aad, &sealed, tag.len()), refused, "{at}");
                counts.1 += 1;
            }
            Some("invalid")
                if flags.contains("InvalidTagSize") || flags.contains("InsecureTagSize") =>
            {
                let refused = Err(Error::InvalidTagLength { len: tag.len() });
                assert_eq!(seal(&key, &iv, &aad, &msg, tag.len()), refused, "{at}");
                assert_eq!(open(&key, &iv, &aad, &sealed, tag.len()), refused, "{at}");
                counts.1 += 1;
            }
            Some("invalid") => {
                assert!(flags.contains("ModifiedTag"), "{at}: {flags}");
                assert_eq!(
                    open(&key, &iv, &aad, &sealed, tag.len()),
                    Err(Error::AuthenticationFailed),
                    "{at}"
                );
                counts.2 += 1;
            }
            other => panic!("{at}: result {other:?}"),
        }
    }
    assert_eq!(counts, (405, 66, 81));
}
