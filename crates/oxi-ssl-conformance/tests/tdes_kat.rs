//! Known-answer tests for Triple DES in ECB, CBC, CFB1, CFB8, CFB64, and OFB:
//! NIST CAVP's TDES vectors, the TMOVS known-answer tests (variable
//! plaintext, inverse permutation, variable key, permutation operation,
//! substitution table) with one key used three times, and the multi-block
//! message tests with two keys (K3 = K1, run as `DesEde` too) and three. The
//! two-key tests decrypt only, as SP 800-67 Rev. 2 allows two-key TDEA for
//! decryption only.
//!
//! CFB1 payloads are bit strings: a record of `n` bits runs the first `n`
//! bits of its bytes, most significant first.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{CbcDecryptor, CbcEncryptor, Cfb1, Cfb8, Cfb64, DesEde, DesEde3, Ofb, Padding};
use oxi_ssl_conformance::kat::{self, Record};

/// Records per mode: 470 for the five TMOVS tests in both directions, 10
/// for MMT2, which decrypts only, and 20 for MMT3.
const RECORDS: usize = 500;

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn block(record: &Record, name: &str) -> [u8; 8] {
    field(record, name)
        .try_into()
        .unwrap_or_else(|_| panic!("line {}: {name} is not 8 bytes", record.line))
}

/// The cipher a record names: DES-EDE3 with its three keys.
fn cipher(record: &Record) -> DesEde3 {
    let mut key = [0u8; 24];
    for (i, part) in key.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *part = block(record, &format!("key{}", i + 1));
    }
    DesEde3::new(&key)
}

/// DES-EDE with K1 K2, for the records whose K3 is K1.
fn two_key(record: &Record) -> Option<DesEde> {
    let (k1, k3) = (field(record, "key1"), field(record, "key3"));
    (k1 == k3).then(|| {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&k1);
        key[8..].copy_from_slice(&field(record, "key2"));
        DesEde::new(&key)
    })
}

fn encrypts(record: &Record) -> bool {
    match record.get("direction") {
        Some("encrypt") => true,
        Some("decrypt") => false,
        other => panic!("line {}: direction {other:?}", record.line),
    }
}

/// A bit string `0101...` as bytes, most significant bit first, and its
/// length in bits.
fn bits(record: &Record, name: &str) -> (Vec<u8>, usize) {
    let text = record
        .get(name)
        .unwrap_or_else(|| panic!("line {}: no field {name}", record.line));
    let mut bytes = vec![0u8; text.len().div_ceil(8)];
    for (i, digit) in text.bytes().enumerate() {
        bytes[i / 8] |= u8::from(digit == b'1') << (7 - i % 8);
    }
    (bytes, text.len())
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Ecb,
    Cbc,
    Cfb1,
    Cfb8,
    Cfb64,
    Ofb,
}

/// Run one record's input through `mode` under the block cipher `C`; the
/// output, which is the record's other payload.
fn run<C>(mode: Mode, cipher: &C, record: &Record, encrypt: bool) -> Vec<u8>
where
    C: oxi_ssl::symm::BlockCipher<8>,
    C: EcbBlocks,
{
    let (input, output) = if encrypt { ("pt", "ct") } else { ("ct", "pt") };
    if let Mode::Cfb1 = mode {
        let iv = block(record, "iv");
        let (mut data, len) = bits(record, &format!("{input}_bits"));
        let mut cfb = Cfb1::new(cipher, &iv);
        let result = if encrypt {
            cfb.encrypt_bits(&mut data, len)
        } else {
            cfb.decrypt_bits(&mut data, len)
        };
        result.unwrap_or_else(|err| panic!("line {}: {err}", record.line));
        let (expected, _) = bits(record, &format!("{output}_bits"));
        // Keep only the bits the record counts.
        if len % 8 != 0 {
            let last = data.len() - 1;
            data[last] &= 0xff << (8 - len % 8);
        }
        assert_eq!(data.len(), expected.len());
        return data;
    }
    let mut data = field(record, input);
    match mode {
        Mode::Ecb => {
            let (blocks, rest) = data.as_chunks_mut::<8>();
            assert!(rest.is_empty());
            cipher.ecb(blocks, encrypt);
        }
        Mode::Cbc => {
            let iv = block(record, "iv");
            let mut out = Vec::new();
            if encrypt {
                let mut cbc = CbcEncryptor::new(cipher, &iv, Padding::None);
                cbc.update(&data, &mut out);
                cbc.finish(&mut out).unwrap_or_else(|err| panic!("{err}"));
            } else {
                let mut cbc = CbcDecryptor::new(cipher, &iv, Padding::None);
                cbc.update(&data, &mut out);
                cbc.finish(&mut out).unwrap_or_else(|err| panic!("{err}"));
            }
            data = out;
        }
        Mode::Cfb8 => {
            let mut cfb = Cfb8::new(cipher, &block(record, "iv"));
            if encrypt {
                cfb.encrypt(&mut data);
            } else {
                cfb.decrypt(&mut data);
            }
        }
        Mode::Cfb64 => {
            let mut cfb = Cfb64::new(cipher, &block(record, "iv"));
            if encrypt {
                cfb.encrypt(&mut data);
            } else {
                cfb.decrypt(&mut data);
            }
        }
        Mode::Ofb => Ofb::new(cipher, &block(record, "iv")).apply_keystream(&mut data),
        Mode::Cfb1 => unreachable!(),
    }
    data
}

/// ECB through the block functions of each Triple DES type.
trait EcbBlocks {
    fn ecb(&self, blocks: &mut [[u8; 8]], encrypt: bool);
}

impl EcbBlocks for DesEde3 {
    fn ecb(&self, blocks: &mut [[u8; 8]], encrypt: bool) {
        if encrypt {
            self.encrypt_blocks(blocks);
        } else {
            self.decrypt_blocks(blocks);
        }
    }
}

impl EcbBlocks for DesEde {
    fn ecb(&self, blocks: &mut [[u8; 8]], encrypt: bool) {
        if encrypt {
            self.encrypt_blocks(blocks);
        } else {
            self.decrypt_blocks(blocks);
        }
    }
}

/// Every record of a mode's file, by DES-EDE3 and, where K3 is K1, by
/// DES-EDE too. Returns the counts of (TMOVS, MMT2, MMT3) records.
fn check(mode: Mode, file: &str) -> (usize, usize, usize) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(records.len(), RECORDS, "{file}");
    let mut counts = (0, 0, 0);
    for record in &records {
        let at = format!("{file} line {}: {:?}", record.line, record.get("test"));
        let encrypt = encrypts(record);
        let expected = if let Mode::Cfb1 = mode {
            bits(record, if encrypt { "ct_bits" } else { "pt_bits" }).0
        } else {
            field(record, if encrypt { "ct" } else { "pt" })
        };
        assert_eq!(
            run(mode, &cipher(record), record, encrypt),
            expected,
            "{at}"
        );
        if let Some(two) = two_key(record) {
            assert_eq!(run(mode, &two, record, encrypt), expected, "{at}: DES-EDE");
        }
        let test = record.get("test").unwrap_or_default();
        if test.ends_with("MMT2") {
            counts.1 += 1;
        } else if test.ends_with("MMT3") {
            counts.2 += 1;
        } else {
            counts.0 += 1;
        }
    }
    counts
}

#[test]
fn tdes_ecb_matches_cavp() {
    assert_eq!(check(Mode::Ecb, "cavp/tdes-ecb.kat"), (470, 10, 20));
}

#[test]
fn tdes_cbc_matches_cavp() {
    assert_eq!(check(Mode::Cbc, "cavp/tdes-cbc.kat"), (470, 10, 20));
}

#[test]
fn tdes_cfb1_matches_cavp() {
    assert_eq!(check(Mode::Cfb1, "cavp/tdes-cfb1.kat"), (470, 10, 20));
}

#[test]
fn tdes_cfb8_matches_cavp() {
    assert_eq!(check(Mode::Cfb8, "cavp/tdes-cfb8.kat"), (470, 10, 20));
}

#[test]
fn tdes_cfb64_matches_cavp() {
    assert_eq!(check(Mode::Cfb64, "cavp/tdes-cfb64.kat"), (470, 10, 20));
}

#[test]
fn tdes_ofb_matches_cavp() {
    assert_eq!(check(Mode::Ofb, "cavp/tdes-ofb.kat"), (470, 10, 20));
}
