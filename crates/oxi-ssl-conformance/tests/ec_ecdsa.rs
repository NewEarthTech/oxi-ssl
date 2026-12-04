//! Known-answer tests for ECDSA over P-256, P-384, and P-521: the NIST ACVP
//! SigGen, SigVer, and deterministic SigGen sets (FIPS 186-5), the RFC 6979
//! appendix A.2 examples, and Wycheproof's verification sets, all regenerated
//! by `scripts/vectors/ec.sh`.
//!
//! Each test checks every record of its files and asserts how many it read,
//! so a file that lost records fails.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl::pkey::ec::{Curve, Error, PrivateKey, PublicKey, Signature};
use oxi_ssl_conformance::hex;
use oxi_ssl_conformance::kat::{self, Record};

fn load(file: &str) -> Vec<Record> {
    kat::load(file).unwrap_or_else(|err| panic!("{err}"))
}

fn field<'a>(record: &'a Record, key: &str) -> &'a str {
    record
        .get(key)
        .unwrap_or_else(|| panic!("line {}: no `{key}`", record.line))
}

fn curve(record: &Record) -> Curve {
    let name = field(record, "curve");
    Curve::from_name(name).unwrap_or_else(|| panic!("unknown curve {name}"))
}

/// The hash a record names, in ACVP ("SHA2-512/224"), Wycheproof
/// ("SHA3-384"), or RFC 6979 ("SHA-256") spelling.
fn hash(record: &Record, key: &str) -> Algorithm {
    let name = field(record, key);
    Algorithm::from_name(name).unwrap_or_else(|| panic!("unknown hash {name}"))
}

fn bytes(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: `{key}` is not hex", record.line))
}

/// The hex value of `key` as an integer at exactly `len` bytes.
fn fixed(record: &Record, key: &str, len: usize) -> Vec<u8> {
    let value = bytes(record, key);
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let value = &value[start..];
    assert!(value.len() <= len, "line {}: `{key}` too long", record.line);
    let mut out = vec![0; len - value.len()];
    out.extend_from_slice(value);
    out
}

/// The digest of the record's message under `algorithm`. For SHAKE128 and
/// SHAKE256 it is 32 and 64 bytes, as FIPS 186-5 uses them.
fn digest(algorithm: Algorithm, message: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(message);
    let mut out = vec![0u8; algorithm.output_len()];
    let finished = if algorithm.is_xof() {
        hasher.finalize_xof_into(&mut out)
    } else {
        hasher.finalize_into(&mut out)
    };
    finished.unwrap_or_else(|err| panic!("{}: {err}", algorithm.name()));
    out
}

fn public_key(record: &Record, curve: Curve, x: &str, y: &str) -> Result<PublicKey, Error> {
    let len = curve.field_len();
    let sec1 = [vec![0x04], fixed(record, x, len), fixed(record, y, len)].concat();
    PublicKey::from_sec1(curve, &sec1)
}

/// A private key and the public key the record expects it to have.
fn key_pair(record: &Record, curve: Curve, d: &str, x: &str, y: &str) -> PrivateKey {
    let key = PrivateKey::from_bytes(curve, &fixed(record, d, curve.order_len()))
        .unwrap_or_else(|err| panic!("line {}: {err}", record.line));
    let expected =
        public_key(record, curve, x, y).unwrap_or_else(|err| panic!("line {}: {err}", record.line));
    assert_eq!(key.public_key(), &expected, "line {}", record.line);
    key
}

fn assert_signature(record: &Record, signature: &Signature) {
    let len = signature.curve().order_len();
    assert_eq!(
        signature.r(),
        fixed(record, "r", len),
        "line {}: r",
        record.line
    );
    assert_eq!(
        signature.s(),
        fixed(record, "s", len),
        "line {}: s",
        record.line
    );
}

/// Every hash and curve the file covered, to show no group went missing.
type Groups = BTreeSet<(String, String)>;

fn group(record: &Record, hash_key: &str) -> (String, String) {
    (
        field(record, "curve").to_owned(),
        field(record, hash_key).to_owned(),
    )
}

#[test]
fn acvp_siggen_matches_every_signature_with_the_given_nonce() {
    let records = load("acvp/ecdsa-siggen.kat");
    let mut groups = Groups::new();
    for record in &records {
        let curve = curve(record);
        let key = key_pair(record, curve, "d", "qx", "qy");
        let digest = digest(hash(record, "hashAlg"), &bytes(record, "message"));
        let k = fixed(record, "k", curve.order_len());
        let signature = key
            .sign_digest_with_nonce(&digest, &k)
            .unwrap_or_else(|err| panic!("line {}: {err}", record.line));
        assert_signature(record, &signature);
        assert_eq!(key.public_key().verify_digest(&digest, &signature), Ok(()));
        groups.insert(group(record, "hashAlg"));
    }
    assert_eq!(records.len(), 144, "4 tests of 12 hashes on 3 curves");
    assert_eq!(groups.len(), 36);
}

#[test]
fn acvp_sigver_accepts_and_rejects_as_expected() {
    let records = load("acvp/ecdsa-sigver.kat");
    let mut groups = Groups::new();
    let mut passed = 0;
    for record in &records {
        let curve = curve(record);
        let digest = digest(hash(record, "hashAlg"), &bytes(record, "message"));
        let len = curve.order_len();
        let verdict = public_key(record, curve, "qx", "qy").and_then(|key| {
            let signature =
                Signature::from_scalars(curve, &fixed(record, "r", len), &fixed(record, "s", len))?;
            key.verify_digest(&digest, &signature)
        });
        let expected = field(record, "testPassed") == "true";
        assert_eq!(
            verdict.is_ok(),
            expected,
            "line {}: {} gave {verdict:?}",
            record.line,
            field(record, "reason")
        );
        passed += usize::from(expected);
        groups.insert(group(record, "hashAlg"));
    }
    assert_eq!(records.len(), 147, "7 tests of 7 hashes on 3 curves");
    assert_eq!(passed, 21, "one valid signature per group");
    assert_eq!(groups.len(), 21);
}

#[test]
fn acvp_deterministic_siggen_matches_every_signature() {
    let records = load("acvp/detecdsa-siggen.kat");
    let mut groups = Groups::new();
    for record in &records {
        let curve = curve(record);
        let key = key_pair(record, curve, "d", "qx", "qy");
        let algorithm = hash(record, "hashAlg");
        let digest = digest(algorithm, &bytes(record, "message"));
        let signature = key
            .sign_digest_deterministic(&digest, algorithm)
            .unwrap_or_else(|err| panic!("line {}: {err}", record.line));
        assert_signature(record, &signature);
        let k = fixed(record, "k", curve.order_len());
        assert_eq!(key.sign_digest_with_nonce(&digest, &k), Ok(signature));
        groups.insert(group(record, "hashAlg"));
    }
    assert_eq!(records.len(), 150, "5 tests of 10 hashes on 3 curves");
    assert_eq!(groups.len(), 30);
}

#[test]
fn rfc6979_examples_match_with_the_derived_and_the_printed_nonce() {
    let records = load("rfc6979/ecdsa.kat");
    let mut groups = Groups::new();
    for record in &records {
        let curve = curve(record);
        let key = key_pair(record, curve, "x", "ux", "uy");
        let algorithm = hash(record, "hash");
        let digest = digest(algorithm, &bytes(record, "msg"));
        let signature = key
            .sign_digest_deterministic(&digest, algorithm)
            .unwrap_or_else(|err| panic!("line {}: {err}", record.line));
        assert_signature(record, &signature);
        let k = fixed(record, "k", curve.order_len());
        assert_eq!(key.sign_digest_with_nonce(&digest, &k), Ok(signature));
        assert_eq!(key.public_key().verify_digest(&digest, &signature), Ok(()));
        groups.insert(group(record, "hash"));
    }
    assert_eq!(records.len(), 30, "2 messages, 5 hashes, 3 curves");
    assert_eq!(groups.len(), 15);
}

/// FIPS 186-5, section 6.4.1, step 13: a nonce that gives `s = 0` must be
/// refused, since `s = 0` gives away `d = -e / r`. The digest is `-r d mod n`
/// for d = 0x11..11 and k = 0x22..22 on P-256; another nonce signs it.
#[test]
fn nonce_giving_s_zero_is_refused() {
    let key = PrivateKey::from_bytes(Curve::P256, &[0x11; 32]).expect("key");
    let digest = hex("f5abebdd21a45dac0ff130feca3ce0bfcc389bbc8ad123e7df25ca7851b12d48")
        .expect("digest hex");
    assert_eq!(
        key.sign_digest_with_nonce(&digest, &[0x22; 32]),
        Err(Error::InvalidNonce)
    );
    let signature = key
        .sign_digest_with_nonce(&digest, &[0x33; 32])
        .expect("another nonce signs");
    let r = hex("51a7580833898ea1b183cbd7350a4099078c6ef1c1e18e970cd7683035f25e7d");
    let s = hex("d3c44179e79fc5d88dce7d9d49cb8b709fb8ff8bc1613a690654f914f641107f");
    assert_eq!(signature.r(), r.expect("r hex"));
    assert_eq!(signature.s(), s.expect("s hex"));
}

/// Checks one Wycheproof verification file: valid signatures verify and
/// invalid ones do not. The files hold no "acceptable" results.
fn wycheproof(file: &str, valid: usize, invalid: usize) {
    let records = load(file);
    let (mut accepted, mut rejected) = (0, 0);
    for record in &records {
        let curve = curve(record);
        let key = PublicKey::from_sec1(curve, &bytes(record, "public"))
            .unwrap_or_else(|err| panic!("{file}:{}: {err}", record.line));
        let digest = digest(hash(record, "sha"), &bytes(record, "msg"));
        let sig = bytes(record, "sig");
        let signature = match field(record, "format") {
            "der" => Signature::from_der(curve, &sig),
            "p1363" if sig.len() == 2 * curve.order_len() => {
                let (r, s) = sig.split_at(curve.order_len());
                Signature::from_scalars(curve, r, s)
            }
            "p1363" => Err(Error::InvalidSignature),
            other => panic!("unknown format {other}"),
        };
        let verdict = signature.and_then(|signature| key.verify_digest(&digest, &signature));
        let context = format!(
            "{file}:{} tcId {} ({})",
            record.line,
            field(record, "tcId"),
            field(record, "comment")
        );
        match field(record, "result") {
            "valid" => {
                assert_eq!(verdict, Ok(()), "{context}");
                accepted += 1;
            }
            "invalid" => {
                assert!(verdict.is_err(), "{context}");
                rejected += 1;
            }
            other => panic!("{context}: unexpected result {other}"),
        }
    }
    assert_eq!((accepted, rejected), (valid, invalid), "{file}");
}

#[test]
fn wycheproof_p256_sha256_der() {
    wycheproof("wycheproof/ecdsa_secp256r1_sha256.kat", 174, 310);
}

#[test]
fn wycheproof_p256_sha512_der() {
    wycheproof("wycheproof/ecdsa_secp256r1_sha512.kat", 243, 311);
}

#[test]
fn wycheproof_p384_sha384_der() {
    wycheproof("wycheproof/ecdsa_secp384r1_sha384.kat", 194, 310);
}

#[test]
fn wycheproof_p384_sha3_384_der() {
    wycheproof("wycheproof/ecdsa_secp384r1_sha3_384.kat", 200, 304);
}

#[test]
fn wycheproof_p521_sha512_der() {
    wycheproof("wycheproof/ecdsa_secp521r1_sha512.kat", 232, 310);
}

#[test]
fn wycheproof_p256_sha256_p1363() {
    wycheproof("wycheproof/ecdsa_secp256r1_sha256_p1363.kat", 173, 89);
}

#[test]
fn wycheproof_p521_sha512_p1363() {
    wycheproof("wycheproof/ecdsa_secp521r1_sha512_p1363.kat", 231, 87);
}
