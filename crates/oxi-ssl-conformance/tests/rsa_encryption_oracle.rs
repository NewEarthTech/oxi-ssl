//! Differential tests for RSA encryption against the `openssl` oracles,
//! through `openssl pkeyutl`: OAEP under every pair of label and MGF1
//! hashes, with and without a label, and PKCS#1 v1.5, each encrypted by one
//! side and decrypted by the other; implicit rejection, where every bad
//! ciphertext of every padding failure class must decrypt to the oracle's
//! synthetic message byte for byte; RSASVE encapsulation both ways; and the
//! errors for bad ciphertexts, long messages, bad exponents, and RSA-PSS
//! keys. Every test skips, saying so on stderr, when no oracle is installed.
//!
//! The differences these tests record are in docs/research/rsa-oracle.md,
//! "Encryption".

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::{PrivateKey, PublicKey};
use oxi_ssl::pkey::rsa::{Error, F4, OaepParams, RsaPrivateKey, RsaPublicKey};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, kat, oracles};

/// Every fixed-length hash in oxi-ssl-hash, all of which OpenSSL takes for
/// OAEP's label and for MGF1.
const HASHES: [Algorithm; 11] = [
    Algorithm::Sha1,
    Algorithm::Sha224,
    Algorithm::Sha256,
    Algorithm::Sha384,
    Algorithm::Sha512,
    Algorithm::Sha512_224,
    Algorithm::Sha512_256,
    Algorithm::Sha3_224,
    Algorithm::Sha3_256,
    Algorithm::Sha3_384,
    Algorithm::Sha3_512,
];

/// SplitMix64, for reproducible keys, seeds, and blinding. Not a secure
/// generator.
struct TestRng(u64);

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        for chunk in dest.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_be_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

fn oracles_or_skip(test: &str) -> Vec<Oracle> {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    found
}

/// A fresh path under the test target's scratch folder, holding `bytes`.
fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rsa-enc-{}-{id}-{name}", std::process::id()));
    std::fs::write(&path, bytes).expect("write scratch file");
    path
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 scratch path")
}

/// OpenSSL's reason for a failure: the field after the function in its
/// first `routines:FUNCTION:REASON` line, or the first line of stderr.
fn reason(stderr: &str) -> String {
    stderr
        .split("routines:")
        .nth(1)
        .and_then(|rest| rest.split(':').nth(1))
        .map_or_else(
            || stderr.lines().next().unwrap_or_default().to_string(),
            str::to_string,
        )
}

/// Runs the oracle and returns its stdout, or its failure reason.
fn output(oracle: &Oracle, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = oracle
        .command()
        .args(args)
        .stdin(Stdio::null())
        .output_in_time()
        .expect("oracle runs");
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(reason(&String::from_utf8_lossy(&out.stderr)))
    }
}

/// OpenSSL's reason for each error this module shares with it.
fn openssl_reason(err: Error) -> &'static str {
    match err {
        Error::CiphertextTooSmall => "data too small",
        Error::CiphertextTooLong => "data greater than mod len",
        Error::CiphertextOutOfRange => "data too large for modulus",
        Error::CiphertextLength => "bad length",
        Error::OaepDecoding => "oaep decoding error",
        Error::PkcsDecoding => "pkcs decoding error",
        Error::MessageTooLong => "data too large for key size",
        Error::BadExponent => "bad e value",
        other => panic!("no OpenSSL reason for {other:?}"),
    }
}

/// A key written for the oracle: the private key as PKCS#8 DER and the
/// public key as SubjectPublicKeyInfo DER.
struct Files {
    key: RsaPrivateKey,
    private: PathBuf,
    public: PathBuf,
}

fn files(key: RsaPrivateKey) -> Files {
    let private = scratch("key.der", &PrivateKey::Rsa(key.clone()).to_der());
    let public = scratch(
        "spki.der",
        &PublicKey::Rsa(key.public_key().clone()).to_der(),
    );
    Files {
        key,
        private,
        public,
    }
}

/// The draft's keys (draft-irtf-cfrg-rsa-guidance-10, Appendix B) of 2048,
/// 2049, 3072, and 4096 bits.
fn draft_keys() -> Vec<RsaPrivateKey> {
    let records = kat::load("rsa/implicit-rejection.kat").unwrap_or_else(|err| panic!("{err}"));
    let mut keys: Vec<RsaPrivateKey> = Vec::new();
    for record in records {
        let der = record.bytes("key").expect("key");
        let Ok(PrivateKey::Rsa(key)) = PrivateKey::from_der(&der) else {
            panic!("line {}: not an RSA key", record.line);
        };
        if keys.iter().all(|k| k.public_key() != key.public_key()) {
            keys.push(key);
        }
    }
    assert_eq!(keys.len(), 4);
    keys
}

fn generated(bits: usize) -> RsaPrivateKey {
    RsaPrivateKey::generate(bits, &F4, &mut TestRng(0xe1c0_0000 + bits as u64))
        .unwrap_or_else(|err| panic!("{err}"))
}

/// Keys of 11, 12, 13, 16, and 18 bytes, from primes the 4.1.1 oracle drew
/// with `openssl prime -generate`: the shortest that holds PKCS#1 v1.5
/// padding, one byte more, a size where `k - 9` is a power of two, a
/// 128-bit key, and another size where the synthetic-length mask has a bit
/// more than the draft's.
fn small_key(k: usize) -> RsaPrivateKey {
    let (p, q): (&[u8], &[u8]) = match k {
        13 => (
            &[0x0f, 0xc7, 0xa8, 0xf4, 0xea, 0x07, 0x7d],
            &[0x0f, 0xe0, 0x40, 0xa4, 0xd5, 0xbf, 0xcd],
        ),
        11 => (
            &[0x0c, 0x85, 0x31, 0x77, 0x49, 0xc5],
            &[0x0e, 0xc6, 0x12, 0xc5, 0x1f, 0x21],
        ),
        12 => (
            &[0xe8, 0xd4, 0xb7, 0x15, 0x3f, 0x55],
            &[0xd8, 0x24, 0x74, 0xb5, 0xa5, 0x4d],
        ),
        18 => (
            &[0xcf, 0x67, 0xa4, 0x02, 0x10, 0x3a, 0x69, 0x35, 0x71],
            &[0xd7, 0x69, 0x72, 0x1c, 0xb4, 0xe7, 0xca, 0xb9, 0x6b],
        ),
        _ => (
            &[0xe6, 0x20, 0xd7, 0xd2, 0x6b, 0x33, 0x04, 0x77],
            &[0xd9, 0x7a, 0xf0, 0x08, 0x56, 0xcb, 0x4c, 0x79],
        ),
    };
    let key = RsaPrivateKey::from_primes(p, q, &F4).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(key.public_key().size(), k);
    key
}

fn oaep_options(params: &OaepParams<'_>) -> Vec<String> {
    let mut options = vec![
        "rsa_padding_mode:oaep".to_string(),
        format!("rsa_oaep_md:{}", params.digest.name()),
        format!("rsa_mgf1_md:{}", params.mgf1_digest.name()),
    ];
    if !params.label.is_empty() {
        options.push(format!(
            "rsa_oaep_label:{}",
            oxi_ssl_conformance::to_hex(params.label)
        ));
    }
    options
}

fn with_pkeyopts<'a>(args: &mut Vec<&'a str>, options: &'a [String]) {
    for option in options {
        args.extend(["-pkeyopt", option]);
    }
}

fn oracle_encrypt(
    oracle: &Oracle,
    public: &Path,
    message: &[u8],
    options: &[String],
) -> Result<Vec<u8>, String> {
    let input = scratch("msg", message);
    let mut args = vec![
        "pkeyutl",
        "-encrypt",
        "-pubin",
        "-inkey",
        path_str(public),
        "-keyform",
        "DER",
        "-in",
        path_str(&input),
    ];
    with_pkeyopts(&mut args, options);
    output(oracle, &args)
}

fn oracle_decrypt(
    oracle: &Oracle,
    files: &Files,
    ciphertext: &[u8],
    options: &[String],
) -> Result<Vec<u8>, String> {
    let input = scratch("ct", ciphertext);
    let mut args = vec![
        "pkeyutl",
        "-decrypt",
        "-inkey",
        path_str(&files.private),
        "-keyform",
        "DER",
        "-in",
        path_str(&input),
    ];
    with_pkeyopts(&mut args, options);
    output(oracle, &args)
}

/// Our result in the form the oracle's takes: the bytes, or OpenSSL's
/// reason for the error.
fn ours<T: AsRef<[u8]>>(result: Result<T, Error>) -> Result<Vec<u8>, String> {
    result
        .map(|bytes| bytes.as_ref().to_vec())
        .map_err(|err| openssl_reason(err).to_string())
}

#[test]
fn oaep_round_trips_with_the_oracles_under_every_hash_pair() {
    let keys = draft_keys();
    let files = files(keys[0].clone());
    let public = files.key.public_key();
    let k = public.size();
    let label: Vec<u8> = (0..=255u8).chain(0..44).collect();
    let mut rng = TestRng(1);
    for oracle in oracles_or_skip("oaep_round_trips_with_the_oracles_under_every_hash_pair") {
        let mut checked = 0;
        for digest in HASHES {
            for mgf1 in HASHES {
                for label in [&[][..], &label] {
                    let params = OaepParams::new(digest)
                        .with_mgf1_digest(mgf1)
                        .with_label(label);
                    let options = oaep_options(&params);
                    let longest = k - 2 * digest.output_len() - 2;
                    let message: Vec<u8> = (0..longest).map(|i| (i * 7) as u8).collect();
                    let ciphertext = public
                        .encrypt_oaep(&params, &message, &mut rng)
                        .unwrap_or_else(|err| panic!("{err}"));
                    let theirs = oracle_decrypt(&oracle, &files, &ciphertext, &options);
                    assert_eq!(
                        theirs.as_ref(),
                        Ok(&message),
                        "{}: oracle decrypts ours, {options:?}",
                        oracle.version
                    );
                    let ciphertext = oracle_encrypt(&oracle, &files.public, &message, &options)
                        .unwrap_or_else(|err| panic!("{}: {err}", oracle.version));
                    let decrypted = files.key.decrypt_oaep(&params, &ciphertext, &mut rng);
                    assert_eq!(
                        decrypted.as_deref(),
                        Ok(&message),
                        "{}: we decrypt the oracle's, {options:?}",
                        oracle.version
                    );
                    checked += 1;
                }
            }
        }
        eprintln!(
            "{}: OAEP {checked} hash pairs and labels, each way",
            oracle.version
        );
    }
}

/// Each fixed-length hash outside [`HASHES`]: MD5, MD5-SHA1, RIPEMD-160,
/// SHA-256/192, BLAKE2b-512, BLAKE2s-256, and KECCAK-224 to 512. Both
/// oracles take every one as the label hash and as the MGF1 hash.
fn other_hashes() -> Vec<Algorithm> {
    Algorithm::ALL
        .iter()
        .copied()
        .filter(|algorithm| !algorithm.is_xof() && !HASHES.contains(algorithm))
        .collect()
}

#[test]
fn oaep_round_trips_with_the_oracles_under_the_other_hashes() {
    let keys = draft_keys();
    let files = files(keys[0].clone());
    let public = files.key.public_key();
    let k = public.size();
    let others = other_hashes();
    assert_eq!(others.len(), 10);
    let mut rng = TestRng(9);
    for oracle in oracles_or_skip("oaep_round_trips_with_the_oracles_under_the_other_hashes") {
        let mut checked = 0;
        for &other in &others {
            for (digest, mgf1) in [
                (other, Algorithm::Sha256),
                (Algorithm::Sha256, other),
                (other, other),
            ] {
                let params = OaepParams::new(digest)
                    .with_mgf1_digest(mgf1)
                    .with_label(b"label");
                let options = oaep_options(&params);
                let longest = k - 2 * digest.output_len() - 2;
                let message: Vec<u8> = (0..longest).map(|i| (i * 5) as u8).collect();
                let ciphertext = public
                    .encrypt_oaep(&params, &message, &mut rng)
                    .unwrap_or_else(|err| panic!("{err}"));
                let theirs = oracle_decrypt(&oracle, &files, &ciphertext, &options);
                assert_eq!(
                    theirs.as_ref(),
                    Ok(&message),
                    "{}: oracle decrypts ours, {options:?}",
                    oracle.version
                );
                let ciphertext = oracle_encrypt(&oracle, &files.public, &message, &options)
                    .unwrap_or_else(|err| panic!("{}: {err}", oracle.version));
                let decrypted = files.key.decrypt_oaep(&params, &ciphertext, &mut rng);
                assert_eq!(
                    decrypted.as_deref(),
                    Ok(&message),
                    "{}: we decrypt the oracle's, {options:?}",
                    oracle.version
                );
                checked += 1;
            }
        }
        eprintln!(
            "{}: OAEP with the other hashes, {checked} pairs, each way",
            oracle.version
        );
    }
}

#[test]
fn oaep_length_limits_match_the_oracles() {
    let files = files(generated(1024));
    let public = files.key.public_key();
    let k = public.size();
    let mut rng = TestRng(2);
    for oracle in oracles_or_skip("oaep_length_limits_match_the_oracles") {
        for digest in HASHES {
            let params = OaepParams::new(digest);
            let options = oaep_options(&params);
            let longest = (k as isize) - 2 * digest.output_len() as isize - 2;
            let lengths: Vec<usize> = if longest >= 0 {
                vec![longest as usize, longest as usize + 1]
            } else {
                vec![0]
            };
            for len in lengths {
                let message = vec![0x42; len];
                let mine = public.encrypt_oaep(&params, &message, &mut rng);
                let theirs = oracle_encrypt(&oracle, &files.public, &message, &options);
                assert_eq!(
                    mine.is_ok(),
                    theirs.is_ok(),
                    "{} {}, {len} bytes",
                    oracle.version,
                    digest.name()
                );
                if let (Err(mine), Err(theirs)) = (mine, theirs) {
                    assert_eq!(openssl_reason(mine), theirs, "{}", digest.name());
                }
            }
            // A key too short for the hash fails to decrypt with the one
            // decoding error on both sides.
            if longest < 0 {
                let ciphertext = vec![0x01; k];
                let mine = files.key.decrypt_oaep(&params, &ciphertext, &mut rng);
                let theirs = oracle_decrypt(&oracle, &files, &ciphertext, &options);
                assert_eq!(ours(mine), theirs, "{}", digest.name());
            }
        }
    }
}

#[test]
fn pkcs1v15_round_trips_with_the_oracles() {
    let mut keys = vec![generated(512), generated(1025), small_key(11)];
    keys.extend(draft_keys());
    let mut rng = TestRng(3);
    for oracle in oracles_or_skip("pkcs1v15_round_trips_with_the_oracles") {
        let mut checked = 0;
        for key in &keys {
            let files = files(key.clone());
            let k = key.public_key().size();
            let max = k - 11;
            for len in [0, 1, k / 2, max.saturating_sub(1), max] {
                if len > max {
                    continue;
                }
                let message: Vec<u8> = (0..len).map(|i| (i * 13 + 1) as u8).collect();
                let ciphertext = key
                    .public_key()
                    .encrypt_pkcs1v15(&message, &mut rng)
                    .unwrap_or_else(|err| panic!("{err}"));
                for options in [vec![], vec!["rsa_pkcs1_implicit_rejection:0".to_string()]] {
                    let theirs = oracle_decrypt(&oracle, &files, &ciphertext, &options);
                    assert_eq!(
                        theirs.as_ref(),
                        Ok(&message),
                        "{}, {k} bytes",
                        oracle.version
                    );
                }
                let ciphertext = oracle_encrypt(&oracle, &files.public, &message, &[])
                    .unwrap_or_else(|err| panic!("{}: {err}", oracle.version));
                let implicit = key.decrypt_pkcs1v15(&ciphertext, &mut rng);
                let explicit = key.decrypt_pkcs1v15_explicit_rejection(&ciphertext, &mut rng);
                assert_eq!(implicit.as_deref(), Ok(&message));
                assert_eq!(explicit.as_deref(), Ok(&message));
                checked += 1;
            }
            let long = vec![0x42; k - 10];
            let mine = key.public_key().encrypt_pkcs1v15(&long, &mut rng);
            let theirs = oracle_encrypt(&oracle, &files.public, &long, &[]);
            assert_eq!(ours(mine), theirs, "{} bytes", k - 10);
        }
        eprintln!(
            "{}: PKCS#1 v1.5 {checked} messages each way",
            oracle.version
        );
    }
}

/// `n` plus a small `delta` as `k` big-endian bytes.
fn near_n(public: &RsaPublicKey, delta: i64) -> Vec<u8> {
    let mut bytes = public.n();
    let mut carry = delta;
    for byte in bytes.iter_mut().rev() {
        let sum = i64::from(*byte) + carry;
        *byte = sum.rem_euclid(256) as u8;
        carry = sum.div_euclid(256);
    }
    bytes
}

/// The integer `value` as `k` big-endian bytes.
fn small(k: usize, value: u8) -> Vec<u8> {
    let mut bytes = vec![0u8; k];
    bytes[k - 1] = value;
    bytes
}

/// `00 02 PS 00 M` with PS of `ps_len` nonzero bytes and M filling the rest,
/// for a `k`-byte key.
fn encoded(k: usize, ps_len: usize, rng: &mut TestRng) -> Vec<u8> {
    let mut em = vec![0x00, 0x02];
    let mut ps = vec![0u8; ps_len];
    rng.fill_bytes(&mut ps).expect("rng");
    em.extend(ps.iter().map(|&b| b | 0x01));
    em.push(0x00);
    let mut message = vec![0u8; k - em.len()];
    rng.fill_bytes(&mut message).expect("rng");
    em.extend(message);
    em
}

/// Ciphertexts of every PKCS#1 v1.5 padding failure class, and valid ones,
/// for `key`, named: each encoded message that breaks one rule, raised to
/// `e` with the public operation; the integers 0, 1, and `n - 1`; random
/// ciphertexts, nearly all with bad padding; and each ciphertext that
/// starts with a zero byte once more without it.
fn padding_cases(key: &RsaPrivateKey, rng: &mut TestRng) -> Vec<(String, Vec<u8>)> {
    let public = key.public_key();
    let k = public.size();
    let mut ems: Vec<(String, Vec<u8>)> = Vec::new();
    let base = encoded(k, k.saturating_sub(3 + 4).max(8), rng);
    if k >= 11 {
        ems.push(("valid, longest message".into(), encoded(k, 8, rng)));
        ems.push(("valid, empty message".into(), encoded(k, k - 3, rng)));
    }
    let edit = |index: usize, value: u8| {
        let mut em = base.clone();
        if let Some(byte) = em.get_mut(index) {
            *byte = value;
        }
        em
    };
    for (name, em) in [
        ("first byte 01", edit(0, 0x01)),
        ("second byte 00", edit(1, 0x00)),
        ("second byte 01", edit(1, 0x01)),
        ("second byte 03", edit(1, 0x03)),
        ("second byte ff", edit(1, 0xff)),
        ("no separator", {
            let mut em = base.clone();
            for byte in em.iter_mut().skip(2) {
                *byte |= 0x01;
            }
            em
        }),
        ("separator at the end, empty message", {
            let mut em = base.clone();
            for byte in em.iter_mut().skip(2) {
                *byte |= 0x01;
            }
            em[k - 1] = 0;
            em
        }),
    ] {
        ems.push((name.into(), em));
    }
    for ps_len in 0..8 {
        if ps_len + 3 <= k {
            ems.push((
                format!("padding of {ps_len} bytes"),
                encoded(k, ps_len, rng),
            ));
        }
        if 2 + ps_len < k {
            ems.push((
                format!("zero at padding byte {ps_len}"),
                edit(2 + ps_len, 0),
            ));
        }
    }
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, em) in ems {
        if let Ok(ciphertext) = public.verify_raw(&em) {
            cases.push((name, ciphertext));
        }
    }
    cases.push(("c = 0".into(), small(k, 0)));
    cases.push(("c = 1".into(), small(k, 1)));
    cases.push(("c = n - 1".into(), near_n(public, -1)));
    // Random ciphertexts below n, a third of them with a leading zero
    // byte; each decrypts to a random encoded message.
    for i in 0..12 {
        let mut c = vec![0u8; k];
        rng.fill_bytes(&mut c).expect("rng");
        if i % 3 == 0 {
            c[0] = 0;
        }
        if public.verify_raw(&c).is_ok() {
            cases.push((format!("random {i}"), c));
        }
    }
    let stripped: Vec<(String, Vec<u8>)> = cases
        .iter()
        .filter(|(_, c)| c.first() == Some(&0) && c.len() > 1)
        .map(|(name, c)| {
            (
                format!("{name}, without its leading zero byte"),
                c[1..].to_vec(),
            )
        })
        .collect();
    cases.extend(stripped);
    cases
}

#[test]
fn implicit_rejection_matches_the_oracles_byte_for_byte() {
    // 12, 18, and 266 bytes are sizes where OpenSSL's synthetic-length
    // mask is one bit longer than the draft's. At 13 and 137 bytes k - 9 is
    // a power of two, where a mask one bit longer still than OpenSSL's
    // would show.
    let mut keys = vec![
        small_key(11),
        small_key(12),
        small_key(13),
        small_key(16),
        small_key(18),
        generated(512),
        generated(1025),
        generated(1096),
        generated(2128),
    ];
    keys.extend(draft_keys());
    let explicit = ["rsa_pkcs1_implicit_rejection:0".to_string()];
    let oracles = oracles_or_skip("implicit_rejection_matches_the_oracles_byte_for_byte");
    let mut rng = TestRng(4);
    let mut totals = vec![(0usize, 0usize, 0usize); oracles.len()];
    for key in &keys {
        let files = files(key.clone());
        let bits = key.public_key().bits();
        for (name, ciphertext) in padding_cases(key, &mut rng) {
            let implicit = key.decrypt_pkcs1v15(&ciphertext, &mut rng);
            let strict = key.decrypt_pkcs1v15_explicit_rejection(&ciphertext, &mut rng);
            let synthetic = strict.is_err();
            for (oracle, total) in oracles.iter().zip(totals.iter_mut()) {
                let theirs = oracle_decrypt(oracle, &files, &ciphertext, &[]);
                assert_eq!(
                    ours(implicit.clone()),
                    theirs,
                    "{} {bits} bits, {name}: implicit rejection",
                    oracle.version
                );
                let theirs_strict = oracle_decrypt(oracle, &files, &ciphertext, &explicit);
                assert_eq!(
                    ours(strict.clone()),
                    theirs_strict,
                    "{} {bits} bits, {name}: explicit rejection",
                    oracle.version
                );
                total.0 += 1;
                if synthetic {
                    total.1 += 1;
                    total.2 += usize::from(!implicit.as_ref().is_ok_and(|m| m.is_empty()));
                }
            }
        }
    }
    for (oracle, (cases, synthetic, nonempty)) in oracles.iter().zip(totals) {
        eprintln!(
            "{}: implicit rejection agrees on {cases} ciphertexts over {} keys, {synthetic} of them synthetic ({nonempty} not empty)",
            oracle.version,
            keys.len()
        );
    }
}

#[test]
fn ciphertext_errors_match_the_oracles() {
    let files = files(generated(1024));
    let key = &files.key;
    let public = key.public_key();
    let k = public.size();
    let mut rng = TestRng(5);
    let valid = public
        .encrypt_pkcs1v15(b"m", &mut rng)
        .unwrap_or_else(|err| panic!("{err}"));
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("one byte", vec![0x05]),
        ("k + 1 bytes, leading zero", [&[0][..], &valid].concat()),
        ("k + 1 bytes, leading one", [&[1][..], &valid].concat()),
        ("n", public.n()),
        ("n + 1", near_n(public, 1)),
        ("all ones", vec![0xff; k]),
        ("n - 1", near_n(public, -1)),
    ];
    let oaep = OaepParams::default();
    // SHA-512 needs a key of 2 * 64 + 2 = 130 bytes, more than this one's
    // 128, but a bad ciphertext is named before the key's size.
    let sha512 = OaepParams::new(Algorithm::Sha512);
    let sha512_cases: [(&str, Vec<u8>); 3] = [
        ("empty", vec![]),
        ("k + 1 bytes", [&[0][..], &valid].concat()),
        ("n", public.n()),
    ];
    for oracle in oracles_or_skip("ciphertext_errors_match_the_oracles") {
        for (name, ciphertext) in &sha512_cases {
            let mine = ours(key.decrypt_oaep(&sha512, ciphertext, &mut rng));
            let theirs = oracle_decrypt(&oracle, &files, ciphertext, &oaep_options(&sha512));
            assert_ne!(mine, Err(openssl_reason(Error::OaepDecoding).to_string()));
            assert_eq!(mine, theirs, "{} oaep sha512: {name}", oracle.version);
        }
        for (name, ciphertext) in &cases {
            let pairs = [
                (
                    "oaep",
                    ours(key.decrypt_oaep(&oaep, ciphertext, &mut rng)),
                    oracle_decrypt(&oracle, &files, ciphertext, &oaep_options(&oaep)),
                ),
                (
                    "pkcs1",
                    ours(key.decrypt_pkcs1v15(ciphertext, &mut rng)),
                    oracle_decrypt(&oracle, &files, ciphertext, &[]),
                ),
                (
                    "pkcs1 explicit",
                    ours(key.decrypt_pkcs1v15_explicit_rejection(ciphertext, &mut rng)),
                    oracle_decrypt(
                        &oracle,
                        &files,
                        ciphertext,
                        &["rsa_pkcs1_implicit_rejection:0".to_string()],
                    ),
                ),
            ];
            for (mode, mine, theirs) in pairs {
                assert_eq!(mine, theirs, "{} {mode}: {name}", oracle.version);
            }
        }
    }
}

fn oracle_encap(oracle: &Oracle, public: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let ciphertext = scratch("encap-ct", &[]);
    let secret = scratch("encap-ss", &[]);
    output(
        oracle,
        &[
            "pkeyutl",
            "-encap",
            "-pubin",
            "-inkey",
            path_str(public),
            "-keyform",
            "DER",
            "-out",
            path_str(&ciphertext),
            "-secret",
            path_str(&secret),
        ],
    )?;
    Ok((
        std::fs::read(&ciphertext).expect("ciphertext"),
        std::fs::read(&secret).expect("secret"),
    ))
}

fn oracle_decap(oracle: &Oracle, files: &Files, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let input = scratch("decap-ct", ciphertext);
    let secret = scratch("decap-ss", &[]);
    output(
        oracle,
        &[
            "pkeyutl",
            "-decap",
            "-inkey",
            path_str(&files.private),
            "-keyform",
            "DER",
            "-in",
            path_str(&input),
            "-secret",
            path_str(&secret),
        ],
    )?;
    Ok(std::fs::read(&secret).expect("secret"))
}

#[test]
fn rsasve_round_trips_with_the_oracles() {
    let mut keys = vec![generated(512), generated(1025)];
    keys.extend(draft_keys());
    let mut rng = TestRng(6);
    for oracle in oracles_or_skip("rsasve_round_trips_with_the_oracles") {
        for key in &keys {
            let files = files(key.clone());
            let k = key.public_key().size();
            for _ in 0..3 {
                let (ciphertext, secret) = key
                    .public_key()
                    .encapsulate(&mut rng)
                    .unwrap_or_else(|err| panic!("{err}"));
                assert_eq!(
                    oracle_decap(&oracle, &files, &ciphertext).as_ref(),
                    Ok(&*secret),
                    "{} {k} bytes",
                    oracle.version
                );
                let (ciphertext, secret) = oracle_encap(&oracle, &files.public)
                    .unwrap_or_else(|err| panic!("{}: {err}", oracle.version));
                assert_eq!(secret.len(), k);
                assert_eq!(
                    key.decapsulate(&ciphertext, &mut rng).as_deref(),
                    Ok(&secret),
                    "{} {k} bytes",
                    oracle.version
                );
            }
            let public = key.public_key();
            let cases: Vec<(&str, Vec<u8>)> = vec![
                ("0", small(k, 0)),
                ("1", small(k, 1)),
                ("2", small(k, 2)),
                ("n - 2", near_n(public, -2)),
                ("n - 1", near_n(public, -1)),
                ("n", public.n()),
                ("all ones", vec![0xff; k]),
                ("k - 1 bytes", small(k, 5)[1..].to_vec()),
                ("k + 1 bytes", [&[0][..], &small(k, 5)].concat()),
            ];
            for (name, ciphertext) in cases {
                assert_eq!(
                    ours(key.decapsulate(&ciphertext, &mut rng)),
                    oracle_decap(&oracle, &files, &ciphertext),
                    "{} {k} bytes: {name}",
                    oracle.version
                );
            }
        }
    }
}

#[test]
fn public_exponent_checks_match_the_oracles() {
    let keys = draft_keys();
    let (n2048, n4096) = (keys[0].public_key().n(), keys[3].public_key().n());
    // 2^bits + 1 or 2^bits - 1, big-endian.
    let power = |bits: usize, plus_one: bool| {
        let mut bytes = vec![0u8; bits / 8 + 1];
        if plus_one {
            bytes[0] = 1;
            bytes[bits / 8] = 1;
        } else {
            bytes[1..].fill(0xff);
        }
        bytes
    };
    let cases: Vec<(&str, &[u8], Vec<u8>)> = vec![
        ("e = 0", &n2048, vec![0]),
        ("e = 1", &n2048, vec![1]),
        ("e = 2", &n2048, vec![2]),
        ("e = 3", &n2048, vec![3]),
        ("e = 65537", &n2048, F4.to_vec()),
        ("e = 2^256 + 1", &n2048, power(256, true)),
        ("e = n", &n2048, n2048.clone()),
        ("e = n + 2", &n2048, near_n(keys[0].public_key(), 2)),
        ("4096 bits, e = 2^64 - 1", &n4096, power(64, false)),
        ("4096 bits, e = 2^64 + 1", &n4096, power(64, true)),
    ];
    let mut rng = TestRng(7);
    for oracle in oracles_or_skip("public_exponent_checks_match_the_oracles") {
        for (name, n, e) in &cases {
            let public = RsaPublicKey::new(n, e).unwrap_or_else(|err| panic!("{name}: {err}"));
            let path = scratch("spki.der", &PublicKey::Rsa(public.clone()).to_der());
            let k = public.size();
            // A message one byte too long: the oracle checks e first.
            for len in [k - 11, k - 10] {
                let message = vec![0x42; len];
                let mine = public.encrypt_pkcs1v15(&message, &mut rng).map(|_| ());
                let theirs = oracle_encrypt(&oracle, &path, &message, &[]).map(|_| ());
                assert_eq!(
                    mine.map_err(|err| openssl_reason(err).to_string()),
                    theirs,
                    "{} {name}: PKCS#1 v1.5, {len} bytes",
                    oracle.version
                );
            }
            let params = OaepParams::default();
            let mine = public.encrypt_oaep(&params, b"m", &mut rng).map(|_| ());
            let theirs = oracle_encrypt(&oracle, &path, b"m", &oaep_options(&params)).map(|_| ());
            assert_eq!(
                mine.map_err(|err| openssl_reason(err).to_string()),
                theirs,
                "{} {name}: OAEP",
                oracle.version
            );
            // RSASVE refuses e = 0 and e = 1 as an invalid key, which this
            // module names BadExponent.
            let mine = public.encapsulate(&mut rng).map(|_| ());
            let theirs = oracle_encap(&oracle, &path).map(|_| ());
            if matches!(e.as_slice(), [0] | [1]) {
                assert_eq!(mine, Err(Error::BadExponent), "{name}");
                assert_eq!(theirs, Err("invalid key".to_string()), "{name}");
            } else {
                assert_eq!(
                    mine.map_err(|err| openssl_reason(err).to_string()),
                    theirs,
                    "{} {name}: RSASVE",
                    oracle.version
                );
            }
        }
    }
}

#[test]
fn rsa_pss_keys_refuse_encryption() {
    let folder = kat::vectors_dir().join("oracle/4.1.1/keys/RSA-PSS");
    let private_pem = std::fs::read(folder.join("priv.pem")).expect("RSA-PSS key");
    let public_pem = std::fs::read(folder.join("pub.pem")).expect("RSA-PSS public key");
    let private = PrivateKey::from_pem(&private_pem).expect("reads");
    let public = PublicKey::from_pem(&public_pem).expect("reads");
    assert!(matches!(private, PrivateKey::RsaPss { .. }));
    assert!(private.rsa_decryption_key().is_none());
    assert!(public.rsa_encryption_key().is_none());
    let rsa = PrivateKey::Rsa(draft_keys()[0].clone());
    assert!(rsa.rsa_decryption_key().is_some());
    assert!(rsa.public_key().rsa_encryption_key().is_some());
    for oracle in oracles_or_skip("rsa_pss_keys_refuse_encryption") {
        let key = path_str(&folder.join("priv.pem")).to_string();
        let spki = path_str(&folder.join("pub.pem")).to_string();
        let input = scratch("in", &[0x02; 256]);
        let input = path_str(&input);
        let out = scratch("out", &[]);
        let out = path_str(&out);
        for args in [
            vec![
                "pkeyutl", "-encrypt", "-pubin", "-inkey", &spki, "-in", input,
            ],
            vec!["pkeyutl", "-decrypt", "-inkey", &key, "-in", input],
            vec![
                "pkeyutl", "-encap", "-pubin", "-inkey", &spki, "-out", out, "-secret", out,
            ],
            vec![
                "pkeyutl", "-decap", "-inkey", &key, "-in", input, "-secret", out,
            ],
        ] {
            assert_eq!(
                output(&oracle, &args).map(|_| ()),
                Err("operation not supported for this keytype".to_string()),
                "{} {}",
                oracle.version,
                args[1]
            );
        }
    }
}

#[test]
fn keys_shorter_than_eleven_bytes_refuse_pkcs1v15_decryption() {
    // 64- and 80-bit keys from primes the 4.1.1 oracle drew.
    let keys = [
        RsaPrivateKey::from_primes(&[0xf3, 0x66, 0x4d, 0x3b], &[0xe6, 0x93, 0x52, 0xd7], &F4),
        RsaPrivateKey::from_primes(
            &[0xee, 0xbd, 0x04, 0x15, 0xb3],
            &[0xd6, 0x62, 0xea, 0xaa, 0x6f],
            &F4,
        ),
    ];
    let mut rng = TestRng(8);
    for oracle in oracles_or_skip("keys_shorter_than_eleven_bytes_refuse_pkcs1v15_decryption") {
        for key in &keys {
            let key = key.as_ref().unwrap_or_else(|err| panic!("{err}"));
            let files = files(key.clone());
            let k = key.public_key().size();
            for value in [2u8, 7] {
                let ciphertext = small(k, value);
                assert_eq!(
                    key.decrypt_pkcs1v15(&ciphertext, &mut rng),
                    Err(Error::PkcsDecoding)
                );
                let mine = key.decrypt_pkcs1v15_explicit_rejection(&ciphertext, &mut rng);
                let theirs = oracle_decrypt(
                    &oracle,
                    &files,
                    &ciphertext,
                    &["rsa_pkcs1_implicit_rejection:0".to_string()],
                );
                assert_eq!(ours(mine), theirs, "{} {k} bytes", oracle.version);
                // The recorded difference: with implicit rejection on, the
                // oracle returns k bytes that change from run to run below
                // 10 bytes, and nothing at 10.
                let first = oracle_decrypt(&oracle, &files, &ciphertext, &[]);
                let second = oracle_decrypt(&oracle, &files, &ciphertext, &[]);
                eprintln!(
                    "DIFF {} {k}-byte key, c = {value}: oracle implicit rejection gives {:02x?} then {:02x?}; oxi-ssl refuses with PkcsDecoding",
                    oracle.version, first, second
                );
            }
        }
    }
}
