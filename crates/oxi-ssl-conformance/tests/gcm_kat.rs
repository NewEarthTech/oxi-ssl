//! Known-answer tests for AES-GCM: the NIST ACVP AES-GCM set (both
//! directions, 96-bit and 120-bit IVs, 128-bit and 32-bit tags) and the
//! Wycheproof AES-GCM file (IVs from 0 to 2056 bits, counter wraps, modified
//! tags), honoring each test's expected result. Every encryption in both
//! runs a second time through the sealer, in pieces.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use oxi_ssl::symm::{Aes, AesGcm, Error, Tag};
use oxi_ssl_conformance::kat::{self, Record};

const ACVP_FILE: &str = "acvp/aes-gcm.kat";
const WYCHEPROOF_FILE: &str = "wycheproof/aes_gcm.kat";

/// ACVP records: encryptions, decryptions that pass, and decryptions that
/// must fail.
const ACVP_ENCRYPT: usize = 30;
const ACVP_DECRYPT_PASS: usize = 20;
const ACVP_DECRYPT_FAIL: usize = 10;

/// Wycheproof records: valid, invalid for a modified tag, and invalid for an
/// empty IV.
const WYCHEPROOF_VALID: usize = 229;
const WYCHEPROOF_MODIFIED_TAG: usize = 81;
const WYCHEPROOF_EMPTY_IV: usize = 6;

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn at(record: &Record, id: &str) -> String {
    format!("line {}: {id} {:?}", record.line, record.get(id))
}

fn gcm(record: &Record) -> AesGcm<Aes> {
    AesGcm::with_cipher(Aes::new(&field(record, "key")).unwrap_or_else(|err| panic!("{err}")))
}

#[derive(Debug, Default, PartialEq)]
struct AcvpCounts {
    encrypt: usize,
    decrypt_pass: usize,
    decrypt_fail: usize,
}

/// One ACVP record. An encryption must give the ciphertext and, cut to
/// `tagLen` bits, the tag. A decryption must give the plaintext when
/// `testPassed` is true, and otherwise fail and leave only zeros.
fn run_acvp(record: &Record, counts: &mut AcvpCounts) {
    let at = at(record, "tcId");
    let gcm = gcm(record);
    let (iv, aad, pt, ct, tag) = (
        field(record, "iv"),
        field(record, "aad"),
        field(record, "pt"),
        field(record, "ct"),
        field(record, "tag"),
    );
    let tag_len = record
        .number("tagLen")
        .unwrap_or_else(|| panic!("{at}: tagLen")) as usize
        / 8;
    assert_eq!(tag.len(), tag_len, "{at}: tag length");
    match (record.get("direction"), record.get("testPassed")) {
        (Some("encrypt"), _) => {
            let mut buffer = pt;
            let computed = gcm
                .encrypt_in_place_detached(&iv, &aad, &mut buffer)
                .unwrap_or_else(|err| panic!("{at}: {err}"));
            assert_eq!(buffer, ct, "{at}: ciphertext");
            assert_eq!(computed.as_bytes()[..tag_len], tag, "{at}: tag");
            counts.encrypt += 1;
        }
        (Some("decrypt"), Some("true")) => {
            let mut buffer = ct;
            gcm.decrypt_in_place_detached(&iv, &aad, &mut buffer, &tag)
                .unwrap_or_else(|err| panic!("{at}: {err}"));
            assert_eq!(buffer, pt, "{at}: plaintext");
            counts.decrypt_pass += 1;
        }
        (Some("decrypt"), Some("false")) => {
            let mut buffer = ct;
            assert_eq!(
                gcm.decrypt_in_place_detached(&iv, &aad, &mut buffer, &tag),
                Err(Error::AuthenticationFailed),
                "{at}"
            );
            assert!(buffer.iter().all(|&b| b == 0), "{at}: plaintext released");
            counts.decrypt_fail += 1;
        }
        other => panic!("{at}: direction and testPassed {other:?}"),
    }
}

#[test]
fn acvp_aes_gcm() {
    let records = kat::load(ACVP_FILE).unwrap_or_else(|err| panic!("{err}"));
    let mut counts = AcvpCounts::default();
    for record in &records {
        run_acvp(record, &mut counts);
    }
    assert_eq!(
        counts,
        AcvpCounts {
            encrypt: ACVP_ENCRYPT,
            decrypt_pass: ACVP_DECRYPT_PASS,
            decrypt_fail: ACVP_DECRYPT_FAIL,
        }
    );
}

#[derive(Debug, Default, PartialEq)]
struct WycheproofCounts {
    valid: usize,
    modified_tag: usize,
    empty_iv: usize,
}

/// One Wycheproof record. A valid test must encrypt to its ciphertext and
/// tag and decrypt back. An invalid test with an empty IV must be refused in
/// both directions; any other invalid test must fail to decrypt and leave
/// only zeros.
fn run_wycheproof(record: &Record, counts: &mut WycheproofCounts) {
    let at = at(record, "tcId");
    let gcm = gcm(record);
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
            assert_eq!(computed.as_bytes()[..], tag, "{at}: tag");
            counts.valid += 1;
        }
        Some("invalid") if iv.is_empty() => {
            let refused = Err(Error::InvalidNonceLength { len: 0 });
            assert_eq!(open, refused, "{at}: decrypt");
            let mut sealed = msg;
            let sealing = gcm.encrypt_in_place_detached(&iv, &aad, &mut sealed);
            assert_eq!(sealing.map(|_| ()), refused, "{at}: encrypt");
            counts.empty_iv += 1;
        }
        Some("invalid") => {
            assert_eq!(open, Err(Error::AuthenticationFailed), "{at}");
            assert!(opened.iter().all(|&b| b == 0), "{at}: plaintext released");
            counts.modified_tag += 1;
        }
        other => panic!("{at}: result {other:?}"),
    }
}

#[test]
fn wycheproof_aes_gcm() {
    let records = kat::load(WYCHEPROOF_FILE).unwrap_or_else(|err| panic!("{err}"));
    let mut counts = WycheproofCounts::default();
    for record in &records {
        run_wycheproof(record, &mut counts);
    }
    assert_eq!(
        counts,
        WycheproofCounts {
            valid: WYCHEPROOF_VALID,
            modified_tag: WYCHEPROOF_MODIFIED_TAG,
            empty_iv: WYCHEPROOF_EMPTY_IV,
        }
    );
}

/// The lengths a plaintext is cut into for the sealer, taken in turn from
/// some start: one byte, a block less one, nothing, a block, a block and
/// one, a few bytes, four blocks.
const CUTS: [usize; 7] = [1, 15, 0, 16, 17, 3, 64];

/// `plaintext` sealed through [`AesGcm::sealer`] in pieces of the lengths
/// [`CUTS`] gives in turn, starting at `start`.
fn seal_in_pieces(record: &Record, plaintext: &[u8], start: usize) -> (Vec<u8>, Tag) {
    let at = at(record, "tcId");
    let mut sealer = gcm(record)
        .sealer(&field(record, "iv"), &field(record, "aad"))
        .unwrap_or_else(|err| panic!("{at}: {err}"));
    let mut buffer = plaintext.to_vec();
    let mut rest = buffer.as_mut_slice();
    for cut in CUTS.iter().cycle().skip(start) {
        if rest.is_empty() {
            break;
        }
        let (piece, after) = rest.split_at_mut((*cut).min(rest.len()));
        sealer
            .update(piece)
            .unwrap_or_else(|err| panic!("{at}: {err}"));
        rest = after;
    }
    (buffer, sealer.finish())
}

/// Every encryption of the ACVP file and every valid test of the Wycheproof
/// file, for each key size, sealed in pieces from each start in [`CUTS`]:
/// the vector's ciphertext and, cut to its length, its tag.
#[test]
fn encryptions_seal_in_pieces_for_every_key_size() {
    let mut counts = BTreeMap::new();
    for (file, plaintext) in [(ACVP_FILE, "pt"), (WYCHEPROOF_FILE, "msg")] {
        let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
        for record in &records {
            let encrypts = match record.get("direction") {
                Some(direction) => direction == "encrypt",
                None => record.get("result") == Some("valid"),
            };
            if !encrypts {
                continue;
            }
            let at = at(record, "tcId");
            let (ct, tag) = (field(record, "ct"), field(record, "tag"));
            for start in 0..CUTS.len() {
                let (sealed, sealed_tag) = seal_in_pieces(record, &field(record, plaintext), start);
                assert_eq!(sealed, ct, "{at}: ciphertext, cuts from {start}");
                assert_eq!(
                    sealed_tag.as_bytes()[..tag.len()],
                    tag,
                    "{at}: tag, cuts from {start}"
                );
            }
            *counts.entry(field(record, "key").len()).or_insert(0) += 1;
        }
    }
    assert_eq!(
        counts,
        BTreeMap::from([(16, ACVP_ENCRYPT + 79), (24, 74), (32, 76)])
    );
}
