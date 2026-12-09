//! Known answers for RSA encryption (vectors/rsa/, made by
//! scripts/vectors/rsa.sh): Project Wycheproof's OAEP and PKCS#1 v1.5
//! decryption files, the implicit-rejection vectors of
//! draft-irtf-cfrg-rsa-guidance-10 (Appendix B), and NIST ACVP's SP 800-56B
//! decryption primitive, which is RSASVE's recovery. RFC 8017 has no
//! examples for either encryption scheme.
//!
//! Wycheproof gives each ciphertext's message but not the seed or padding
//! string that made it, so the deterministic encryptions are checked by
//! recovering the encoded message with the raw private operation, reading
//! the seed or the padding string out of it, and encrypting again: the
//! ciphertext must come back byte for byte.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::rsa::{Error, OaepParams, RsaPrivateKey};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::kat::{self, Record};

/// SplitMix64, for reproducible blinding. Not a secure generator.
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

/// Every Wycheproof OAEP file, the last three with three-prime keys.
const WYCHEPROOF_OAEP: [&str; 25] = [
    "rsa/wycheproof-oaep-2048-sha1-mgf1sha1.kat",
    "rsa/wycheproof-oaep-2048-sha224-mgf1sha1.kat",
    "rsa/wycheproof-oaep-2048-sha224-mgf1sha224.kat",
    "rsa/wycheproof-oaep-2048-sha256-mgf1sha1.kat",
    "rsa/wycheproof-oaep-2048-sha256-mgf1sha256.kat",
    "rsa/wycheproof-oaep-2048-sha384-mgf1sha1.kat",
    "rsa/wycheproof-oaep-2048-sha384-mgf1sha384.kat",
    "rsa/wycheproof-oaep-2048-sha512-224-mgf1sha1.kat",
    "rsa/wycheproof-oaep-2048-sha512-224-mgf1sha512-224.kat",
    "rsa/wycheproof-oaep-2048-sha512-mgf1sha1.kat",
    "rsa/wycheproof-oaep-2048-sha512-mgf1sha512.kat",
    "rsa/wycheproof-oaep-3072-sha256-mgf1sha1.kat",
    "rsa/wycheproof-oaep-3072-sha256-mgf1sha256.kat",
    "rsa/wycheproof-oaep-3072-sha512-256-mgf1sha1.kat",
    "rsa/wycheproof-oaep-3072-sha512-256-mgf1sha512-256.kat",
    "rsa/wycheproof-oaep-3072-sha512-mgf1sha1.kat",
    "rsa/wycheproof-oaep-3072-sha512-mgf1sha512.kat",
    "rsa/wycheproof-oaep-4096-sha256-mgf1sha1.kat",
    "rsa/wycheproof-oaep-4096-sha256-mgf1sha256.kat",
    "rsa/wycheproof-oaep-4096-sha512-mgf1sha1.kat",
    "rsa/wycheproof-oaep-4096-sha512-mgf1sha512.kat",
    "rsa/wycheproof-oaep-misc.kat",
    "rsa/wycheproof-three-primes-oaep-2048-sha1-mgf1sha1.kat",
    "rsa/wycheproof-three-primes-oaep-3072-sha224-mgf1sha224.kat",
    "rsa/wycheproof-three-primes-oaep-4096-sha256-mgf1sha256.kat",
];

/// Wycheproof's PKCS#1 v1.5 decryption files.
const WYCHEPROOF_PKCS1: [&str; 3] = [
    "rsa/wycheproof-pkcs1-2048.kat",
    "rsa/wycheproof-pkcs1-3072.kat",
    "rsa/wycheproof-pkcs1-4096.kat",
];

fn records(file: &str) -> Vec<Record> {
    let all = kat::load(file).unwrap_or_else(|err| panic!("{err}"));
    assert!(!all.is_empty(), "{file}: no records");
    all
}

fn bytes(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: bad `{key}`", record.line))
}

fn text<'a>(record: &'a Record, key: &str) -> &'a str {
    record
        .get(key)
        .unwrap_or_else(|| panic!("line {}: no `{key}`", record.line))
}

fn algorithm(record: &Record, key: &str) -> Algorithm {
    let name = text(record, key);
    Algorithm::from_name(name).unwrap_or_else(|| panic!("line {}: hash {name}", record.line))
}

/// Hex that may have an odd number of digits, as ACVP writes integers.
fn integer(record: &Record, key: &str) -> Vec<u8> {
    let digits = text(record, key);
    let padded = if digits.len() % 2 == 1 {
        format!("0{digits}")
    } else {
        digits.to_string()
    };
    oxi_ssl_conformance::hex(&padded).unwrap_or_else(|| panic!("line {}: bad `{key}`", record.line))
}

/// The record's private key from its parts: `n`, `e`, `d`, `p`, `q`, and,
/// when present and not empty, `dp`, `dq`, and `qinv` (or ACVP's `dmp1`,
/// `dmq1`, and `iqmp`). A key of more primes gives each further prime's
/// `r3`, `d3`, and `t3`, then `r4`, and so on, and must be valid.
fn private_key(record: &Record) -> RsaPrivateKey {
    let get = |key: &str| integer(record, key);
    let others: Vec<[Vec<u8>; 3]> = (3..)
        .map_while(|i| {
            record.get(&format!("r{i}"))?;
            Some([format!("r{i}"), format!("d{i}"), format!("t{i}")].map(|name| get(&name)))
        })
        .collect();
    if !others.is_empty() {
        let quintuple = ["p", "q", "dp", "dq", "qinv"].map(get);
        let others: Vec<[&[u8]; 3]> = others
            .iter()
            .map(|triplet| triplet.each_ref().map(Vec::as_slice))
            .collect();
        let key = RsaPrivateKey::read_components(
            &get("n"),
            &get("e"),
            &get("d"),
            quintuple.each_ref().map(Vec::as_slice),
            &others,
        )
        .unwrap_or_else(|err| panic!("line {}: {err}", record.line));
        assert_eq!(key.problem(), None, "line {}", record.line);
        return key;
    }
    let crt_names = if record.get("dp").is_some() {
        ["dp", "dq", "qinv"]
    } else {
        ["dmp1", "dmq1", "iqmp"]
    };
    let crt = crt_names.map(|name| record.get(name).filter(|value| !value.is_empty()));
    let crt = match crt {
        [Some(_), Some(_), Some(_)] => Some(crt_names.map(get)),
        _ => None,
    };
    let (p, q) = (get("p"), get("q"));
    let crt_refs = crt
        .as_ref()
        .map(|[dp, dq, qinv]| [&dp[..], &dq[..], &qinv[..]]);
    RsaPrivateKey::from_components(&get("n"), &get("e"), &get("d"), &[&p, &q], crt_refs)
        .unwrap_or_else(|err| panic!("line {}: {err}", record.line))
}

fn oaep_params<'a>(record: &Record, label: &'a [u8]) -> OaepParams<'a> {
    OaepParams::new(algorithm(record, "sha"))
        .with_mgf1_digest(algorithm(record, "mgfSha"))
        .with_label(label)
}

/// MGF1 by RFC 8017 B.2.1, for reading seeds out of encoded messages.
fn mgf1(algorithm: Algorithm, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for counter in 0u32.. {
        if out.len() >= len {
            break;
        }
        let mut hasher = Hasher::new(algorithm);
        hasher.update(seed);
        hasher.update(&counter.to_be_bytes());
        let mut block = vec![0u8; algorithm.output_len()];
        hasher
            .finalize_into(&mut block)
            .unwrap_or_else(|err| panic!("{err}"));
        out.extend_from_slice(&block);
    }
    out.truncate(len);
    out
}

/// Runs `check` on every record of every file, and fails with every
/// mismatch. Returns the number of records.
fn check_all(files: &[&str], mut check: impl FnMut(&Record) -> Option<String>) -> usize {
    let mut failures = Vec::new();
    let mut count = 0;
    for file in files {
        for record in records(file) {
            count += 1;
            if let Some(why) = check(&record) {
                failures.push(format!(
                    "{file} line {} (tcId {}): {why}",
                    record.line,
                    record.get("tcId").or(record.get("id")).unwrap_or("?")
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
    count
}

#[test]
fn wycheproof_oaep_decryption() {
    let mut rng = TestRng(1);
    let mut errors: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let count = check_all(&WYCHEPROOF_OAEP, |r| {
        let key = private_key(r);
        let label = bytes(r, "label");
        let message = bytes(r, "msg");
        let decrypted = key.decrypt_oaep(&oaep_params(r, &label), &bytes(r, "ct"), &mut rng);
        let outcome = match &decrypted {
            Ok(_) => "decrypts".to_string(),
            Err(err) => format!("{err:?}"),
        };
        *errors
            .entry(format!(
                "{} [{}] {}",
                text(r, "result"),
                text(r, "flags"),
                text(r, "comment")
            ))
            .or_default()
            .entry(outcome)
            .or_default() += 1;
        match (text(r, "result"), decrypted) {
            ("valid", Ok(found)) if *found == message => None,
            ("valid", other) => Some(format!("valid, got {other:?}")),
            ("invalid", Ok(found)) => Some(format!("invalid, decrypted to {found:02x?}")),
            (_, Err(Error::OaepDecoding)) if text(r, "flags").contains("InvalidOaepPadding") => {
                None
            }
            ("invalid", Err(err)) if text(r, "flags").contains("InvalidOaepPadding") => Some(
                format!("padding error is {err:?}, not the one decoding error"),
            ),
            ("invalid", Err(_)) => None,
            ("acceptable", Ok(found)) if *found == message => None,
            ("acceptable", Err(_)) => None,
            (result, other) => Some(format!("{result}: {other:?}")),
        }
    });
    for (case, outcomes) in &errors {
        eprintln!("  {case}: {outcomes:?}");
    }
    eprintln!("Wycheproof OAEP decryption: {count} records");
}

#[test]
fn wycheproof_oaep_encryption_with_the_recovered_seed() {
    let mut rng = TestRng(2);
    let mut checked = 0;
    check_all(&WYCHEPROOF_OAEP, |r| {
        if text(r, "result") != "valid" {
            return None;
        }
        let key = private_key(r);
        let label = bytes(r, "label");
        let params = oaep_params(r, &label);
        let ciphertext = bytes(r, "ct");
        // EM = 00 || maskedSeed || maskedDB; seed = maskedSeed xor
        // MGF(maskedDB).
        let em = key
            .sign_raw(&ciphertext, &mut rng)
            .unwrap_or_else(|err| panic!("line {}: {err}", r.line));
        let h_len = params.digest.output_len();
        let (masked_seed, masked_db) = em[1..].split_at(h_len);
        let mask = mgf1(params.mgf1_digest, masked_db, h_len);
        let seed: Vec<u8> = masked_seed.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
        let again = key
            .public_key()
            .encrypt_oaep_with_seed(&params, &bytes(r, "msg"), &seed);
        checked += 1;
        (again.as_ref() != Ok(&ciphertext)).then(|| format!("re-encrypted to {again:02x?}"))
    });
    eprintln!("Wycheproof OAEP: {checked} valid ciphertexts re-encrypted byte for byte");
    assert!(checked > 0);
}

#[test]
fn wycheproof_pkcs1v15_decryption() {
    let mut rng = TestRng(3);
    let mut synthetic = 0;
    let count = check_all(&WYCHEPROOF_PKCS1, |r| {
        let key = private_key(r);
        let ciphertext = bytes(r, "ct");
        let message = bytes(r, "msg");
        let max = key.public_key().size() - 11;
        let implicit = key.decrypt_pkcs1v15(&ciphertext, &mut rng);
        let explicit = key.decrypt_pkcs1v15_explicit_rejection(&ciphertext, &mut rng);
        let flags = text(r, "flags");
        match text(r, "result") {
            "valid" => (implicit.as_deref() != Ok(&message) || explicit.as_deref() != Ok(&message))
                .then(|| format!("valid: {implicit:02x?} / {explicit:02x?}")),
            _ if flags.contains("InvalidPkcs1Padding") => match (implicit, explicit) {
                (Ok(found), Err(Error::PkcsDecoding))
                    if *found != message && found.len() <= max =>
                {
                    synthetic += 1;
                    None
                }
                other => Some(format!("bad padding: {other:02x?}")),
            },
            _ => match (implicit, explicit) {
                (Ok(found), _) if *found == message => {
                    Some("malformed ciphertext decrypted".to_string())
                }
                (_, Ok(_)) => Some("malformed ciphertext decrypted explicitly".to_string()),
                _ => None,
            },
        }
    });
    eprintln!(
        "Wycheproof PKCS#1 v1.5 decryption: {count} records, {synthetic} bad paddings gave a synthetic message"
    );
}

#[test]
fn wycheproof_pkcs1v15_encryption_with_the_recovered_padding() {
    let mut rng = TestRng(4);
    let mut checked = 0;
    check_all(&WYCHEPROOF_PKCS1, |r| {
        if text(r, "result") != "valid" {
            return None;
        }
        let key = private_key(r);
        let ciphertext = bytes(r, "ct");
        let message = bytes(r, "msg");
        let em = key
            .sign_raw(&ciphertext, &mut rng)
            .unwrap_or_else(|err| panic!("line {}: {err}", r.line));
        let padding = &em[2..em.len() - message.len() - 1];
        let again = key
            .public_key()
            .encrypt_pkcs1v15_with_padding(&message, padding);
        checked += 1;
        (again.as_ref() != Ok(&ciphertext)).then(|| format!("re-encrypted to {again:02x?}"))
    });
    eprintln!("Wycheproof PKCS#1 v1.5: {checked} valid ciphertexts re-encrypted byte for byte");
    assert!(checked > 0);
}

#[test]
fn implicit_rejection_vectors_of_the_draft() {
    let mut rng = TestRng(5);
    let mut valid = 0;
    let count = check_all(&["rsa/implicit-rejection.kat"], |r| {
        let key = match PrivateKey::from_der(&bytes(r, "key")) {
            Ok(PrivateKey::Rsa(key)) => key,
            other => return Some(format!("key: {other:?}")),
        };
        if key.public_key().bits().to_string() != text(r, "bits") {
            return Some(format!("a {}-bit key", key.public_key().bits()));
        }
        let ciphertext = bytes(r, "ct");
        let message = bytes(r, "msg");
        let implicit = key.decrypt_pkcs1v15(&ciphertext, &mut rng);
        if implicit.as_deref() != Ok(&message) {
            return Some(format!("got {implicit:02x?}"));
        }
        let explicit = key.decrypt_pkcs1v15_explicit_rejection(&ciphertext, &mut rng);
        if text(r, "comment").starts_with("Valid") {
            valid += 1;
            (explicit.as_deref() != Ok(&message)).then(|| format!("explicit: {explicit:02x?}"))
        } else {
            (explicit != Err(Error::PkcsDecoding)).then(|| format!("explicit: {explicit:02x?}"))
        }
    });
    eprintln!("draft-irtf-cfrg-rsa-guidance-10: {count} records, {valid} valid");
    assert_eq!(count, 48);
}

#[test]
fn acvp_decryption_primitive_is_rsasve_recovery() {
    let mut rng = TestRng(6);
    let count = check_all(&["rsa/acvp-decprim.kat"], |r| {
        let key = private_key(r);
        let k = key.public_key().size();
        let mut ciphertext = integer(r, "ct");
        if ciphertext.len() < k {
            ciphertext.splice(0..0, std::iter::repeat_n(0, k - ciphertext.len()));
        }
        let recovered = key.decapsulate(&ciphertext, &mut rng);
        match (text(r, "testPassed"), recovered) {
            ("true", Ok(secret)) => {
                let mut expected = integer(r, "pt");
                expected.splice(0..0, std::iter::repeat_n(0, k - expected.len()));
                (*secret != expected).then(|| "wrong secret".to_string())
            }
            ("false", Err(Error::CiphertextTooSmall | Error::CiphertextOutOfRange)) => None,
            (passed, other) => Some(format!("testPassed {passed}: {other:?}")),
        }
    });
    eprintln!("ACVP RSA decryption primitive (SP 800-56B Rev. 2): {count} records");
}
