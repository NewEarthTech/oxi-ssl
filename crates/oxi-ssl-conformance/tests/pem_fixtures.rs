//! PEM tests over the oracle fixtures in `vectors/oracle-der/`: each `.pem`
//! that OpenSSL wrote decodes to its `.der` twin, `encode` writes the same
//! text byte for byte, and mutated PEM never panics the decoder.

#![forbid(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use oxi_ssl::pem;
use oxi_ssl_conformance::kat::vectors_dir;

/// The label OpenSSL writes for each fixture kind, keyed by the part of the
/// file name before `.pem` or `.der`.
fn label(stem: &str) -> &'static str {
    match stem.rsplit('.').next() {
        Some("pkcs8") => "PRIVATE KEY",
        Some("spki") => "PUBLIC KEY",
        Some("cert") => "CERTIFICATE",
        Some("csr") => "CERTIFICATE REQUEST",
        Some("crl") => "X509 CRL",
        _ => panic!("no label for fixture {stem}"),
    }
}

/// Each fixture as (stem, PEM text, DER).
fn fixture_pairs() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let dir = vectors_dir().join("oracle-der");
    let mut stems: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            name.strip_suffix(".pem").map(str::to_owned)
        })
        .collect();
    stems.sort();
    stems
        .into_iter()
        .map(|stem| {
            let read = |ext: &str| {
                let path = dir.join(format!("{stem}.{ext}"));
                std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
            };
            let (text, der) = (read("pem"), read("der"));
            (stem, text, der)
        })
        .collect()
}

#[test]
fn every_pem_fixture_decodes_to_its_der_twin() {
    let mismatches: Vec<String> = fixture_pairs()
        .iter()
        .filter(|(stem, text, der)| {
            pem::decode(text).map(|block| (block.label().to_owned(), block.contents().to_vec()))
                != Ok((label(stem).to_owned(), der.clone()))
        })
        .map(|(stem, _, _)| stem.clone())
        .collect();
    assert_eq!(mismatches, Vec::<String>::new());
}

#[test]
fn encode_writes_each_pem_fixture_byte_for_byte() {
    let pairs = fixture_pairs();
    let mismatches: Vec<String> = pairs
        .iter()
        .filter(|(stem, text, der)| pem::encode(label(stem), der).as_bytes() != text.as_slice())
        .map(|(stem, _, _)| stem.clone())
        .collect();
    println!("encode: {} PEM fixtures compared", pairs.len());
    assert_eq!(mismatches, Vec::<String>::new());
    assert!(pairs.len() >= 17);
}

/// A deterministic generator (SplitMix64), so every run mutates the same way.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

const PEM_BYTES: &[u8] = b"-=\n\r \t:ABZaz09+/\x00\xff";

#[test]
fn mutated_pem_never_panics_the_decoder() {
    let pairs = fixture_pairs();
    let mut rng = SplitMix64(0x7065_6d2d_6d75_7400);
    let per_fixture = 30_000usize.div_ceil(pairs.len());
    let mut panics = Vec::new();
    let mut decoded = 0;
    for (stem, text, _) in &pairs {
        for round in 0..per_fixture {
            let mut input = text.clone();
            match round % 3 {
                0 => {
                    let bit = rng.below(input.len() * 8);
                    input[bit / 8] ^= 1 << (bit % 8);
                }
                1 => input.truncate(rng.below(input.len())),
                _ => {
                    let at = rng.below(input.len());
                    input.insert(at, PEM_BYTES[rng.below(PEM_BYTES.len())]);
                }
            }
            match catch_unwind(AssertUnwindSafe(|| pem::decode_all(&input).is_ok())) {
                Ok(true) => decoded += 1,
                Ok(false) => {}
                Err(_) => panics.push(format!("{stem} round {round}")),
            }
        }
    }
    println!(
        "pem mutation: {} inputs, {decoded} decoded",
        per_fixture * pairs.len()
    );
    assert_eq!(panics, Vec::<String>::new());
}
