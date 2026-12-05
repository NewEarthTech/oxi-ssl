//! Known-answer tests for AES-CFB1, AES-CFB8, and AES-CFB128: the NIST ACVP
//! sets, trimmed to the first 16 tests of each group, with their Monte Carlo
//! groups, run by the procedures of the ACVP symmetric specification
//! (draft-celi-acvp-symmetric §6.1.1.4 to §6.1.1.7).
//!
//! CFB1 payloads are given in bits: a payload of `n` bits is the first `n`
//! bits of its hex field, most significant first.

#![forbid(unsafe_code)]

use oxi_ssl::symm::{Aes, BLOCK_SIZE, Cfb1, Cfb8, Cfb128};
use oxi_ssl_conformance::kat::{self, Record};

/// Functional and Monte Carlo records per file: 384 and 6.
const AFT_RECORDS: usize = 384;
const MCT_RECORDS: usize = 6;

/// Outer and inner iterations of the ACVP Monte Carlo tests.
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

/// The input and the expected output of a functional record.
fn input_output(record: &Record) -> (Vec<u8>, Vec<u8>) {
    if encrypts(record) {
        (field(record, "pt"), field(record, "ct"))
    } else {
        (field(record, "ct"), field(record, "pt"))
    }
}

/// The CFB segment size a test runs.
#[derive(Clone, Copy, Debug)]
enum Segment {
    Bit,
    Byte,
    Block,
}

/// One stream of any segment size.
enum Stream {
    Bit(Cfb1<Aes>),
    Byte(Cfb8<Aes>),
    Block(Cfb128<Aes>),
}

impl Stream {
    fn new(segment: Segment, key: &[u8], iv: &[u8; BLOCK_SIZE]) -> Self {
        match segment {
            Segment::Bit => Self::Bit(Cfb1::new(cipher(key), iv)),
            Segment::Byte => Self::Byte(Cfb8::new(cipher(key), iv)),
            Segment::Block => Self::Block(Cfb128::new(cipher(key), iv)),
        }
    }

    /// Run the first `bits` bits of `data`; whole bytes for CFB8 and CFB128.
    fn run(&mut self, encrypt: bool, data: &mut [u8], bits: usize) {
        match (self, encrypt) {
            (Self::Bit(cfb), true) => cfb.encrypt_bits(data, bits).expect("bit count"),
            (Self::Bit(cfb), false) => cfb.decrypt_bits(data, bits).expect("bit count"),
            (Self::Byte(cfb), true) => cfb.encrypt(data),
            (Self::Byte(cfb), false) => cfb.decrypt(data),
            (Self::Block(cfb), true) => cfb.encrypt(data),
            (Self::Block(cfb), false) => cfb.decrypt(data),
        }
    }
}

fn functional_tests(file: &str, segment: Segment) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in records.iter().filter(|r| r.get("testType") == Some("AFT")) {
        let at = format!("{file} line {}: tcId {:?}", record.line, record.get("tcId"));
        let iv = block(&field(record, "iv"));
        let (mut data, expected) = input_output(record);
        let bits = match segment {
            Segment::Bit => {
                let bits = record.number("payloadLen").expect("payloadLen");
                usize::try_from(bits).expect("bit count")
            }
            Segment::Byte | Segment::Block => 8 * data.len(),
        };
        assert_eq!(data.len(), bits.div_ceil(8), "{at}: payload length");
        Stream::new(segment, &field(record, "key"), &iv).run(encrypts(record), &mut data, bits);
        if bits % 8 != 0 {
            let keep = 0xffu8 << (8 - bits % 8);
            if let Some(last) = data.last_mut() {
                *last &= keep;
            }
        }
        assert_eq!(data, expected, "{at}");
        checked += 1;
    }
    assert_eq!(checked, AFT_RECORDS, "{file}");
}

/// The key of the next outer iteration: the key XOR the last `key.len()`
/// bytes of `outputs`, the bytes or packed bits of the last outputs.
fn shuffle_key(key: &mut [u8], tail: &[u8]) {
    let tail = &tail[tail.len() - key.len()..];
    for (key_byte, tail_byte) in key.iter_mut().zip(tail) {
        *key_byte ^= tail_byte;
    }
}

/// Bits, one per byte as 0 or 1, packed most significant first.
fn pack(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8)
        .map(|chunk| chunk.iter().fold(0, |byte, bit| (byte << 1) | bit))
        .collect()
}

/// One CFB1 or CFB8 Monte Carlo record (§6.1.1.4, §6.1.1.5): each inner
/// iteration runs one segment, the next input is the IV's next segment for
/// the first 128 (or 16) iterations and then the output 128 (or 16)
/// segments back, and the key absorbs the last key-length bits of output.
fn run_monte_carlo_by_segment(record: &Record, segment: Segment) {
    let encrypt = encrypts(record);
    let (input_name, output_name) = if encrypt { ("pt", "ct") } else { ("ct", "pt") };
    let result = |i: usize, name: &str| field(record, &format!("resultsArray.{i}.{name}"));
    let at = format!("line {}", record.line);
    // Segments per block: 128 bits or 16 bytes. A segment rides in one byte:
    // a bit as 0 or 1, a byte as itself.
    let per_block = match segment {
        Segment::Bit => 128,
        Segment::Byte => 16,
        Segment::Block => unreachable!("CFB128 runs as a block mode"),
    };
    let to_segment = |byte: u8| match segment {
        Segment::Bit => byte >> 7,
        _ => byte,
    };
    let iv_segments = |iv: &[u8; BLOCK_SIZE]| -> Vec<u8> {
        match segment {
            Segment::Bit => iv
                .iter()
                .flat_map(|byte| (0..8).rev().map(move |shift| (byte >> shift) & 1))
                .collect(),
            _ => iv.to_vec(),
        }
    };
    let pack_segments = |segments: &[u8]| match segment {
        Segment::Bit => pack(segments),
        _ => segments.to_vec(),
    };

    let mut key = result(0, "key");
    let mut iv = block(&result(0, "iv"));
    let mut input = to_segment(result(0, input_name)[0]);
    for i in 0..MCT_OUTER {
        assert_eq!(key, result(i, "key"), "{at}: key {i}");
        assert_eq!(iv.to_vec(), result(i, "iv"), "{at}: iv {i}");
        assert_eq!(
            input,
            to_segment(result(i, input_name)[0]),
            "{at}: input {i}"
        );
        let mut stream = Stream::new(segment, &key, &iv);
        let iv_parts = iv_segments(&iv);
        let mut outputs = Vec::with_capacity(MCT_INNER);
        for j in 0..MCT_INNER {
            let mut byte = match segment {
                Segment::Bit => input << 7,
                _ => input,
            };
            let bits = match segment {
                Segment::Bit => 1,
                _ => 8,
            };
            stream.run(encrypt, core::slice::from_mut(&mut byte), bits);
            outputs.push(to_segment(byte));
            input = if j < per_block {
                iv_parts[j]
            } else {
                outputs[j - per_block]
            };
        }
        let last = *outputs.last().expect("outputs");
        assert_eq!(
            to_segment(result(i, output_name)[0]),
            last,
            "{at}: output {i}"
        );
        let key_segments = match segment {
            Segment::Bit => 8 * key.len(),
            _ => key.len(),
        };
        shuffle_key(
            &mut key,
            &pack_segments(&outputs[MCT_INNER - key_segments..]),
        );
        iv = block(&pack_segments(&outputs[MCT_INNER - per_block..]));
        input = outputs[MCT_INNER - 1 - per_block];
    }
}

/// One CFB128 Monte Carlo record (§6.1.1.6): as CBC's, with the stream
/// continuing across the inner iterations.
fn run_monte_carlo_cfb128(record: &Record) {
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
        let mut stream = Stream::new(Segment::Block, &key, &iv);
        let (mut previous, mut last) = ([0u8; BLOCK_SIZE], iv);
        for _ in 0..MCT_INNER {
            let mut output = input;
            stream.run(encrypt, &mut output, 128);
            input = last;
            previous = last;
            last = output;
        }
        assert_eq!(last.to_vec(), result(i, output_name), "{at}: output {i}");
        let mut tail = previous.to_vec();
        tail.extend_from_slice(&last);
        shuffle_key(&mut key, &tail);
        iv = last;
        input = previous;
    }
}

fn monte_carlo_tests(file: &str, segment: Segment) {
    let records = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    let mut checked = 0;
    for record in records.iter().filter(|r| r.get("testType") == Some("MCT")) {
        match segment {
            Segment::Block => run_monte_carlo_cfb128(record),
            _ => run_monte_carlo_by_segment(record, segment),
        }
        checked += 1;
    }
    assert_eq!(checked, MCT_RECORDS, "{file}");
}

#[test]
fn acvp_aes_cfb1_functional_tests() {
    functional_tests("acvp/aes-cfb1.kat", Segment::Bit);
}

#[test]
fn acvp_aes_cfb1_monte_carlo_tests() {
    monte_carlo_tests("acvp/aes-cfb1.kat", Segment::Bit);
}

#[test]
fn acvp_aes_cfb8_functional_tests() {
    functional_tests("acvp/aes-cfb8.kat", Segment::Byte);
}

#[test]
fn acvp_aes_cfb8_monte_carlo_tests() {
    monte_carlo_tests("acvp/aes-cfb8.kat", Segment::Byte);
}

#[test]
fn acvp_aes_cfb128_functional_tests() {
    functional_tests("acvp/aes-cfb128.kat", Segment::Block);
}

#[test]
fn acvp_aes_cfb128_monte_carlo_tests() {
    monte_carlo_tests("acvp/aes-cfb128.kat", Segment::Block);
}
