//! Known-answer tests for AES: the FIPS 197 appendix examples and the NIST
//! ACVP AES-ECB vector set, its Monte Carlo groups included.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, BLOCK_SIZE};
use oxi_ssl_conformance::kat::{self, Record};

const ACVP_FILE: &str = "acvp/aes-ecb.kat";

/// AFT records in [`ACVP_FILE`]: GFSbox, KeySbox, VarTxt, VarKey, and MMT, for
/// three key sizes and both directions.
const ACVP_AFT_RECORDS: usize = 2138;

/// Monte Carlo records in [`ACVP_FILE`]: one per key size and direction.
const ACVP_MCT_RECORDS: usize = 6;

/// Outer and inner iterations of the ACVP AES Monte Carlo test.
const MCT_OUTER: usize = 100;
const MCT_INNER: usize = 1000;

fn hex(text: &str) -> Vec<u8> {
    oxi_ssl_conformance::hex(text).unwrap_or_else(|| panic!("bad hex: {text}"))
}

fn block(bytes: &[u8]) -> [u8; BLOCK_SIZE] {
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("{} bytes is not one block", bytes.len()))
}

fn field(record: &Record, name: &str) -> Vec<u8> {
    record
        .bytes(name)
        .unwrap_or_else(|| panic!("line {}: no hex field {name}", record.line))
}

fn cipher(key: &[u8]) -> Aes {
    Aes::new(key).unwrap_or_else(|err| panic!("{err}"))
}

fn load() -> Vec<Record> {
    kat::load(ACVP_FILE).unwrap_or_else(|err| panic!("{err}"))
}

/// Whether the record's group encrypts; panics on an unknown direction.
fn encrypts(record: &Record) -> bool {
    match record.get("direction") {
        Some("encrypt") => true,
        Some("decrypt") => false,
        other => panic!("line {}: direction {other:?}", record.line),
    }
}

fn check_fips_197_example(key: &str, plaintext: &str, ciphertext: &str) {
    let aes = cipher(&hex(key));
    let mut data = block(&hex(plaintext));
    aes.encrypt_block(&mut data);
    assert_eq!(data.to_vec(), hex(ciphertext), "encrypt");
    aes.decrypt_block(&mut data);
    assert_eq!(data.to_vec(), hex(plaintext), "decrypt");
}

#[test]
fn fips_197_appendix_b_cipher_example() {
    check_fips_197_example(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "3243f6a8885a308d313198a2e0370734",
        "3925841d02dc09fbdc118597196a0b32",
    );
}

#[test]
fn fips_197_appendix_c1_aes128() {
    check_fips_197_example(
        "000102030405060708090a0b0c0d0e0f",
        "00112233445566778899aabbccddeeff",
        "69c4e0d86a7b0430d8cdb78070b4c55a",
    );
}

#[test]
fn fips_197_appendix_c2_aes192() {
    check_fips_197_example(
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        "00112233445566778899aabbccddeeff",
        "dda97ca4864cdfe06eaf70a0ec0d7191",
    );
}

#[test]
fn fips_197_appendix_c3_aes256() {
    check_fips_197_example(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "00112233445566778899aabbccddeeff",
        "8ea2b7ca516745bfeafc49904b496089",
    );
}

/// Every AFT record, one block or many: one-block records go through the
/// one-block methods, the rest through the multi-block methods.
#[test]
fn acvp_aes_ecb_functional_tests() {
    let mut checked = 0;
    for record in load().iter().filter(|r| r.get("testType") == Some("AFT")) {
        let aes = cipher(&field(record, "key"));
        let (input, output) = if encrypts(record) {
            ("pt", "ct")
        } else {
            ("ct", "pt")
        };
        let input = field(record, input);
        let (blocks, rest) = input.as_chunks::<BLOCK_SIZE>();
        assert!(rest.is_empty(), "line {}: partial block", record.line);
        let mut data = blocks.to_vec();
        match (encrypts(record), data.as_mut_slice()) {
            (true, [one]) => aes.encrypt_block(one),
            (false, [one]) => aes.decrypt_block(one),
            (true, many) => aes.encrypt_blocks(many),
            (false, many) => aes.decrypt_blocks(many),
        }
        assert_eq!(
            data.as_flattened(),
            field(record, output).as_slice(),
            "line {}: tcId {:?}",
            record.line,
            record.get("tcId")
        );
        checked += 1;
    }
    assert_eq!(checked, ACVP_AFT_RECORDS);
}

/// One Monte Carlo record, per the ACVP AES-ECB Monte Carlo procedure: 100
/// outer iterations of 1000 chained block operations under one key, each
/// outer iteration checking its key, input, and output against
/// `resultsArray.i`, then deriving the next key from the last one or two
/// outputs.
fn run_monte_carlo(record: &Record) {
    let encrypt = encrypts(record);
    let (input_name, output_name) = if encrypt { ("pt", "ct") } else { ("ct", "pt") };
    let result = |i: usize, name: &str| field(record, &format!("resultsArray.{i}.{name}"));

    let mut key = result(0, "key");
    let mut input = block(&result(0, input_name));
    for i in 0..MCT_OUTER {
        assert_eq!(key, result(i, "key"), "line {}: key {i}", record.line);
        assert_eq!(
            input.to_vec(),
            result(i, input_name),
            "line {}: input {i}",
            record.line
        );

        let aes = cipher(&key);
        let mut data = input;
        let mut previous = [0u8; BLOCK_SIZE];
        for _ in 0..MCT_INNER {
            previous = data;
            if encrypt {
                aes.encrypt_block(&mut data);
            } else {
                aes.decrypt_block(&mut data);
            }
        }
        // `previous` now holds the input of the last operation, which is the
        // output of the one before it.
        let last = data;
        assert_eq!(
            last.to_vec(),
            result(i, output_name),
            "line {}: output {i}",
            record.line
        );

        let mut tail = previous.to_vec();
        tail.extend_from_slice(&last);
        let tail = &tail[tail.len() - key.len()..];
        for (key_byte, tail_byte) in key.iter_mut().zip(tail) {
            *key_byte ^= tail_byte;
        }
        input = last;
    }
}

#[test]
fn acvp_aes_ecb_monte_carlo_tests() {
    let mut checked = 0;
    for record in load().iter().filter(|r| r.get("testType") == Some("MCT")) {
        run_monte_carlo(record);
        checked += 1;
    }
    assert_eq!(checked, ACVP_MCT_RECORDS);
}
