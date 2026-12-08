//! Differential tests of the MD5, MD5-SHA1, RIPEMD-160, SHA-256/192,
//! BLAKE2, and Keccak digests against every oracle's `openssl dgst -binary`
//! on messages of a few MiB, fed whole and in uneven pieces. Every length
//! from 0 to 300 bytes and around each block multiple to 10,000 bytes is in
//! `digest_oracle.rs`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{oracles, to_hex};

const NEW_DIGESTS: [Algorithm; 10] = [
    Algorithm::Md5,
    Algorithm::Md5Sha1,
    Algorithm::Ripemd160,
    Algorithm::Sha256_192,
    Algorithm::Blake2b512,
    Algorithm::Blake2s256,
    Algorithm::Keccak224,
    Algorithm::Keccak256,
    Algorithm::Keccak384,
    Algorithm::Keccak512,
];

/// 1 MiB, 2 MiB and a byte, and 3 MiB less 7 bytes: whole blocks and
/// partial ones for every block length.
const LENGTHS: [usize; 3] = [1 << 20, (2 << 20) + 1, (3 << 20) - 7];

fn message(len: usize) -> Vec<u8> {
    let mut state = len as u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

#[test]
fn new_digests_match_the_oracles_on_mib_messages() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!(
            "SKIP: digest MiB: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("digest_mib_oracle");
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let messages: Vec<(Vec<u8>, PathBuf)> = LENGTHS
        .iter()
        .map(|&len| {
            let body = message(len);
            let path = dir.join(len.to_string());
            fs::write(&path, &body).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            (body, path)
        })
        .collect();
    for oracle in &oracles {
        let mut compared = 0;
        for algorithm in NEW_DIGESTS {
            let output = oracle
                .command()
                .args(["dgst", &format!("-{}", algorithm.name()), "-binary"])
                .args(messages.iter().map(|(_, path)| path))
                .stdin(std::process::Stdio::null())
                .output_in_time()
                .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
            assert!(
                output.status.success(),
                "{}: {}",
                oracle.version,
                algorithm.name()
            );
            let len = algorithm.output_len();
            for ((body, _), theirs) in messages.iter().zip(output.stdout.chunks(len)) {
                for piece in [body.len(), 4097, 333] {
                    let mut hasher = Hasher::new(algorithm);
                    for chunk in body.chunks(piece) {
                        hasher.update(chunk);
                    }
                    let mut ours = vec![0u8; len];
                    hasher
                        .finalize_into(&mut ours)
                        .expect("a fixed-length digest");
                    assert_eq!(
                        to_hex(&ours),
                        to_hex(theirs),
                        "{}: {}, {} bytes in pieces of {piece}",
                        oracle.version,
                        algorithm.name(),
                        body.len()
                    );
                }
                compared += 1;
            }
        }
        println!("digest MiB: {}: {compared} comparisons", oracle.version);
        assert_eq!(compared, NEW_DIGESTS.len() * LENGTHS.len());
    }
}
