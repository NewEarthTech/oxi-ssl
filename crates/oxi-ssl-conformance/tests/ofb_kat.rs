//! Known-answer tests for AES-OFB: the NIST ACVP AES-OFB set, trimmed to the
//! first 16 tests of each group, with its Monte Carlo groups, run by the
//! procedure of the ACVP symmetric specification (§6.1.1.3).

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, BLOCK_SIZE, Ofb};
use oxi_ssl_conformance::kat::{self, Record};

const ACVP_FILE: &str = "acvp/aes-ofb.kat";

/// Functional and Monte Carlo records in [`ACVP_FILE`].
const AFT_RECORDS: usize = 384;
const MCT_RECORDS: usize = 6;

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

fn stream(key: &[u8], iv: &[u8; BLOCK_SIZE]) -> Ofb<Aes> {
    Ofb::new(Aes::new(key).unwrap_or_else(|err| panic!("{err}")), iv)
}

fn names(record: &Record) -> (&'static str, &'static str) {
    match record.get("direction") {
        Some("encrypt") => ("pt", "ct"),
        Some("decrypt") => ("ct", "pt"),
        other => panic!("line {}: direction {other:?}", record.line),
    }
}

#[test]
fn acvp_aes_ofb_functional_tests() {
    let records = kat::load(ACVP_FILE).unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in records.iter().filter(|r| r.get("testType") == Some("AFT")) {
        let at = format!("line {}: tcId {:?}", record.line, record.get("tcId"));
        let (input, output) = names(record);
        let mut data = field(record, input);
        stream(&field(record, "key"), &block(&field(record, "iv"))).apply_keystream(&mut data);
        assert_eq!(data, field(record, output), "{at}");
        checked += 1;
    }
    assert_eq!(checked, AFT_RECORDS);
}

/// One Monte Carlo record: 100 outer iterations of 1000 blocks of one
/// stream, each input the output two blocks back (the IV for the second),
/// then the key shuffle of §6.1.1.7.
fn run_monte_carlo(record: &Record) {
    let (input_name, output_name) = names(record);
    let result = |i: usize, name: &str| field(record, &format!("resultsArray.{i}.{name}"));
    let at = format!("line {}", record.line);

    let mut key = result(0, "key");
    let mut iv = block(&result(0, "iv"));
    let mut input = block(&result(0, input_name));
    for i in 0..MCT_OUTER {
        assert_eq!(key, result(i, "key"), "{at}: key {i}");
        assert_eq!(iv.to_vec(), result(i, "iv"), "{at}: iv {i}");
        assert_eq!(input.to_vec(), result(i, input_name), "{at}: input {i}");
        let mut ofb = stream(&key, &iv);
        let (mut previous, mut last) = ([0u8; BLOCK_SIZE], iv);
        for _ in 0..MCT_INNER {
            let mut output = input;
            ofb.apply_keystream(&mut output);
            input = last;
            previous = last;
            last = output;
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
fn acvp_aes_ofb_monte_carlo_tests() {
    let records = kat::load(ACVP_FILE).unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in records.iter().filter(|r| r.get("testType") == Some("MCT")) {
        run_monte_carlo(record);
        checked += 1;
    }
    assert_eq!(checked, MCT_RECORDS);
}
