//! Differential tests of the digests and HMAC against the `openssl` oracles.
//!
//! Every oracle hashes the same deterministic pseudo-random messages: each
//! length from 0 to 300 bytes, and the lengths one below, at, and one above
//! every multiple of each block length up to 10,000 bytes. The messages are
//! files, and one `openssl dgst -binary` run hashes them all, because
//! `-binary` writes the digests back to back. So each comparison costs one
//! process per oracle, algorithm, and key or output length, not one per
//! message. An algorithm an oracle does not list is skipped, with a line on
//! stderr.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use oxi_ssl::hash::{
    Algorithm, Blake2b512, Blake2s256, Digest, Hasher, Hmac, Keccak224, Keccak256, Keccak384,
    Keccak512, Md5, Md5Sha1, Ripemd160, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224,
    Sha256, Sha256_192, Sha384, Sha512, Sha512_224, Sha512_256,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, to_hex};

/// Every message length up to this one is tested.
const SHORT_MESSAGES: usize = 300;
/// The longest message, in bytes.
const LONGEST_MESSAGE: usize = 10_000;
/// The SHAKE output lengths: shorter than a lane, both default lengths, one
/// past each rate, and several squeezes long.
const XOF_LENGTHS: [usize; 6] = [1, 32, 64, 137, 169, 500];
/// Seeds keys apart from messages of the same length.
const KEY_SEED: u64 = 1 << 32;

/// Deterministic bytes from SplitMix64 seeded with `seed`.
fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        bytes.extend((z ^ (z >> 31)).to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// The test messages, each written to a file in `dir` named by its length.
/// The oracle runs in `dir` and gets the short names, which keeps its
/// command line within the Windows limit. Each test writes its own folder,
/// named for the test and this process, and removes it when done, so runs
/// that share a target folder never read each other's half-written files.
struct Messages {
    dir: PathBuf,
    names: Vec<String>,
    bodies: Vec<Vec<u8>>,
}

impl Messages {
    fn write(test: &str) -> Self {
        let mut lengths: BTreeSet<usize> = (0..=SHORT_MESSAGES).collect();
        for &algorithm in Algorithm::ALL {
            let block = algorithm.block_len();
            for boundary in (block..=LONGEST_MESSAGE + 1).step_by(block) {
                lengths.extend([boundary - 1, boundary, boundary + 1]);
            }
        }
        lengths.retain(|&len| len <= LONGEST_MESSAGE);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("digest_oracle-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        let mut names = Vec::new();
        let mut bodies = Vec::new();
        for len in lengths {
            let name = len.to_string();
            let body = pseudo_random_bytes(len as u64, len);
            let path = dir.join(&name);
            fs::write(&path, &body).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            names.push(name);
            bodies.push(body);
        }
        Self { dir, names, bodies }
    }
}

impl Drop for Messages {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The algorithms `openssl list -digest-algorithms` names, read from its
/// `Provided:` section when it has one, since the legacy section also lists
/// names the oracle no longer accepts.
fn listed(oracle: &Oracle) -> Vec<Algorithm> {
    let output = oracle
        .command()
        .args(["list", "-digest-algorithms"])
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    assert!(
        output.status.success(),
        "{}: list -digest-algorithms failed",
        oracle.version
    );
    let text = String::from_utf8_lossy(&output.stdout);
    let provided = text.find("Provided:").map_or(&*text, |at| &text[at..]);
    let mut algorithms = Vec::new();
    for token in provided.split(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | ',')) {
        if let Some(algorithm) = Algorithm::from_name(token)
            && !algorithms.contains(&algorithm)
        {
            algorithms.push(algorithm);
        }
    }
    algorithms
}

/// Runs `openssl dgst -<name> <options> -binary` over every message and
/// splits its output into one `out_len`-byte digest per message.
fn oracle_digests(
    messages: &Messages,
    oracle: &Oracle,
    name: &str,
    options: &[String],
    out_len: usize,
) -> Vec<Vec<u8>> {
    let output = oracle
        .command()
        .current_dir(&messages.dir)
        .arg("dgst")
        .arg(format!("-{name}"))
        .args(options)
        .arg("-binary")
        .args(&messages.names)
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    assert!(
        output.status.success(),
        "{}: dgst -{name} {options:?}: {}",
        oracle.version,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout.len(),
        messages.names.len() * out_len,
        "{}: dgst -{name} {options:?}: output length",
        oracle.version
    );
    output.stdout.chunks(out_len).map(<[u8]>::to_vec).collect()
}

/// Compares the oracle's output for each message with `ours`, and returns
/// how many messages it compared.
fn compare(
    messages: &Messages,
    oracle: &Oracle,
    what: &str,
    expected: &[Vec<u8>],
    ours: impl Fn(&[u8]) -> Vec<u8>,
) -> usize {
    let bodies = &messages.bodies;
    assert_eq!(expected.len(), bodies.len());
    for (body, theirs) in bodies.iter().zip(expected) {
        assert_eq!(
            to_hex(&ours(body)),
            to_hex(theirs),
            "{}: {what}, {}-byte message",
            oracle.version,
            body.len()
        );
    }
    expected.len()
}

/// Runs `check` over the test's messages against every oracle for each
/// algorithm `wanted` picks that the oracle lists, and skips the others on
/// stderr. Each oracle must make at least one comparison.
fn for_each_listed(
    test: &str,
    wanted: impl Fn(Algorithm) -> bool,
    check: impl Fn(&Messages, &Oracle, Algorithm) -> usize,
) {
    let oracles = oxi_ssl_conformance::oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let messages = Messages::write(test);
    for oracle in &oracles {
        let listed = listed(oracle);
        let mut compared = 0;
        for &algorithm in Algorithm::ALL
            .iter()
            .filter(|&&algorithm| wanted(algorithm))
        {
            if listed.contains(&algorithm) {
                compared += check(&messages, oracle, algorithm);
            } else {
                eprintln!(
                    "SKIP: {test}: {} does not list {}",
                    oracle.version,
                    algorithm.name()
                );
            }
        }
        println!("{test}: {}: {compared} comparisons", oracle.version);
        assert!(compared > 0, "{test}: {} compared nothing", oracle.version);
    }
}

fn digest(algorithm: Algorithm, message: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(message);
    let mut out = vec![0u8; algorithm.output_len()];
    hasher
        .finalize_into(&mut out)
        .unwrap_or_else(|err| panic!("{}: {err}", algorithm.name()));
    out
}

fn xof(algorithm: Algorithm, message: &[u8], len: usize) -> Vec<u8> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(message);
    let mut out = vec![0u8; len];
    hasher
        .finalize_xof_into(&mut out)
        .unwrap_or_else(|err| panic!("{}: {err}", algorithm.name()));
    out
}

/// The full HMAC tag over the digest `algorithm` names.
fn hmac(algorithm: Algorithm, key: &[u8], message: &[u8]) -> Vec<u8> {
    fn tag<D: Digest>(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut mac = Hmac::<D>::default();
        mac.set_key(key);
        mac.update(message);
        let mut tag = D::ZEROED_OUTPUT;
        mac.finalize_into(&mut tag);
        tag.as_ref().to_vec()
    }
    match algorithm {
        Algorithm::Sha1 => tag::<Sha1>(key, message),
        Algorithm::Sha224 => tag::<Sha224>(key, message),
        Algorithm::Sha256 => tag::<Sha256>(key, message),
        Algorithm::Sha384 => tag::<Sha384>(key, message),
        Algorithm::Sha512 => tag::<Sha512>(key, message),
        Algorithm::Sha512_224 => tag::<Sha512_224>(key, message),
        Algorithm::Sha512_256 => tag::<Sha512_256>(key, message),
        Algorithm::Sha3_224 => tag::<Sha3_224>(key, message),
        Algorithm::Sha3_256 => tag::<Sha3_256>(key, message),
        Algorithm::Sha3_384 => tag::<Sha3_384>(key, message),
        Algorithm::Sha3_512 => tag::<Sha3_512>(key, message),
        Algorithm::Md5 => tag::<Md5>(key, message),
        Algorithm::Md5Sha1 => tag::<Md5Sha1>(key, message),
        Algorithm::Ripemd160 => tag::<Ripemd160>(key, message),
        Algorithm::Sha256_192 => tag::<Sha256_192>(key, message),
        Algorithm::Blake2b512 => tag::<Blake2b512>(key, message),
        Algorithm::Blake2s256 => tag::<Blake2s256>(key, message),
        Algorithm::Keccak224 => tag::<Keccak224>(key, message),
        Algorithm::Keccak256 => tag::<Keccak256>(key, message),
        Algorithm::Keccak384 => tag::<Keccak384>(key, message),
        Algorithm::Keccak512 => tag::<Keccak512>(key, message),
        other => panic!("no HMAC over {}", other.name()),
    }
}

/// Each test's messages live in a folder named for the test and this
/// process, which goes when the test is done with it, so a run never reads
/// another's files.
#[test]
fn each_test_writes_and_removes_a_folder_of_its_own() {
    let first = Messages::write("probe-first");
    let second = Messages::write("probe-second");
    assert_ne!(first.dir, second.dir);
    let name = first
        .dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());
    assert!(
        name.as_deref()
            .is_some_and(|name| name.ends_with(&format!("-{}", std::process::id()))),
        "{}",
        first.dir.display()
    );
    let written = fs::read(first.dir.join("300")).unwrap_or_default();
    assert_eq!(written, first.bodies[300]);
    let dir = first.dir.clone();
    drop(first);
    assert!(!dir.exists(), "{} is left behind", dir.display());
    assert!(second.dir.exists());
}

#[test]
fn digests_match_the_oracles() {
    for_each_listed(
        "digests",
        |algorithm| !algorithm.is_xof(),
        |messages, oracle, algorithm| {
            let name = algorithm.name();
            let expected = oracle_digests(messages, oracle, name, &[], algorithm.output_len());
            compare(messages, oracle, name, &expected, |message| {
                digest(algorithm, message)
            })
        },
    );
}

#[test]
fn shake_matches_the_oracles_at_several_output_lengths() {
    for_each_listed("shake", Algorithm::is_xof, |messages, oracle, algorithm| {
        let name = algorithm.name();
        XOF_LENGTHS
            .into_iter()
            .map(|len| {
                let options = ["-xoflen".to_string(), len.to_string()];
                let expected = oracle_digests(messages, oracle, name, &options, len);
                let what = format!("{name} -xoflen {len}");
                compare(messages, oracle, &what, &expected, |message| {
                    xof(algorithm, message, len)
                })
            })
            .sum()
    });
}

/// Keys shorter than, equal to, and longer than the block. The oracle
/// rejects an empty `hexkey:`, so the empty key is left to the unit tests.
#[test]
fn hmac_matches_the_oracles_for_keys_around_the_block() {
    for_each_listed(
        "hmac",
        |algorithm| !algorithm.is_xof(),
        |messages, oracle, algorithm| {
            let name = algorithm.name();
            let block = algorithm.block_len();
            [1, 20, block - 1, block, block + 1, 2 * block + 5]
                .into_iter()
                .map(|key_len| {
                    let key = pseudo_random_bytes(KEY_SEED + key_len as u64, key_len);
                    let options = [
                        "-mac".to_string(),
                        "HMAC".to_string(),
                        "-macopt".to_string(),
                        format!("hexkey:{}", to_hex(&key)),
                    ];
                    let expected =
                        oracle_digests(messages, oracle, name, &options, algorithm.output_len());
                    let what = format!("HMAC-{name}, {key_len}-byte key");
                    compare(messages, oracle, &what, &expected, |message| {
                        hmac(algorithm, &key, message)
                    })
                })
                .sum()
        },
    );
}
