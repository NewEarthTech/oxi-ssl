//! Known-answer tests for AES-CBC: the NIST ACVP AES-CBC set, trimmed to the
//! first 16 tests of each group, with its Monte Carlo groups.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{
    Aes, BLOCK_SIZE, CbcDecryptor, CbcEncryptor, Padding, cbc_decrypt, cbc_encrypt,
};
use oxi_ssl_conformance::kat::{self, Record};

const ACVP_FILE: &str = "acvp/aes-cbc.kat";

/// AFT records (GFSBox, KeySBox, VarTxt, VarKey, MMT, HACT; three key sizes;
/// both directions) and Monte Carlo records in [`ACVP_FILE`].
const ACVP_AFT_RECORDS: usize = 396;
const ACVP_MCT_RECORDS: usize = 6;

/// Outer and inner iterations of the ACVP AES Monte Carlo test.
const MCT_OUTER: usize = 100;
const MCT_INNER: usize = 1000;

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

fn cipher(key: &[u8]) -> Aes {
    Aes::new(key).unwrap_or_else(|err| panic!("{err}"))
}

fn encrypts(record: &Record) -> bool {
    match record.get("direction") {
        Some("encrypt") => true,
        Some("decrypt") => false,
        other => panic!("line {}: direction {other:?}", record.line),
    }
}

fn load() -> Vec<Record> {
    kat::load(ACVP_FILE).unwrap_or_else(|err| panic!("{err}"))
}

#[test]
fn acvp_aes_cbc_functional_tests() {
    let mut checked = 0;
    for record in load().iter().filter(|r| r.get("testType") == Some("AFT")) {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let aes = cipher(&field(record, "key"));
        let iv = block(&field(record, "iv"));
        let (pt, ct) = (field(record, "pt"), field(record, "ct"));
        let result = if encrypts(record) {
            (cbc_encrypt(&aes, &iv, &pt, Padding::None), ct)
        } else {
            (cbc_decrypt(&aes, &iv, &ct, Padding::None), pt)
        };
        assert_eq!(result.0.as_ref(), Ok(&result.1), "{at}");
        checked += 1;
    }
    assert_eq!(checked, ACVP_AFT_RECORDS);
}

/// One Monte Carlo record, per the ACVP AES-CBC Monte Carlo procedure: 100
/// outer iterations, each a CBC chain of 1000 blocks under one key and IV
/// whose input block j + 1 is output block j − 1 (the IV for j = 0). Each
/// outer iteration checks its key, IV, input, and output against
/// `resultsArray.i`, then XORs the last one or two outputs into the key,
/// takes the last output as the next IV, and the one before as the next
/// input.
fn run_monte_carlo(record: &Record) {
    let encrypt = encrypts(record);
    let (input_name, output_name) = if encrypt { ("pt", "ct") } else { ("ct", "pt") };
    let result = |i: usize, name: &str| field(record, &format!("resultsArray.{i}.{name}"));
    let at = format!("line {}", record.line);

    let mut key = result(0, "key");
    let mut iv = block(&result(0, "iv"));
    let mut input = block(&result(0, input_name));
    for i in 0..MCT_OUTER {
        assert_eq!(key, result(i, "key"), "{at}: key {i}");
        assert_eq!(iv.to_vec(), result(i, "iv"), "{at}: iv {i}");
        assert_eq!(input.to_vec(), result(i, input_name), "{at}: input {i}");

        let aes = cipher(&key);
        let mut encryptor = CbcEncryptor::new(&aes, &iv, Padding::None);
        let mut decryptor = CbcDecryptor::new(&aes, &iv, Padding::None);
        let (mut previous, mut last) = ([0u8; BLOCK_SIZE], iv);
        for _ in 0..MCT_INNER {
            let mut output = Vec::with_capacity(BLOCK_SIZE);
            if encrypt {
                encryptor.update(&input, &mut output);
            } else {
                decryptor.update(&input, &mut output);
            }
            // The next input is the output before this one: the IV first.
            input = last;
            previous = last;
            last = block(&output);
        }
        assert_eq!(last.to_vec(), result(i, output_name), "{at}: output {i}");

        let mut tail = previous.to_vec();
        tail.extend_from_slice(&last);
        let tail = &tail[tail.len() - key.len()..];
        for (key_byte, tail_byte) in key.iter_mut().zip(tail) {
            *key_byte ^= tail_byte;
        }
        iv = last;
        input = previous;
    }
}

#[test]
fn acvp_aes_cbc_monte_carlo_tests() {
    let mut checked = 0;
    for record in load().iter().filter(|r| r.get("testType") == Some("MCT")) {
        run_monte_carlo(record);
        checked += 1;
    }
    assert_eq!(checked, ACVP_MCT_RECORDS);
}
