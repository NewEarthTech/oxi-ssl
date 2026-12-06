//! Known answers for RSA: NIST ACVP's FIPS 186-5 keyGen, sigGen, and sigVer
//! sets and its signature primitive, and Project Wycheproof's PKCS#1 v1.5 and
//! PSS verification files (vectors/rsa/, made by scripts/vectors/rsa.sh);
//! and NIST CAVP's FIPS 186-2 ANSI X9.31 signatures
//! (vectors/cavp/rsa-x931-siggen.kat, made by scripts/vectors/rsa-x931.sh).

#![forbid(unsafe_code)]

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl::pkey::rsa::{Error, F4, PssParams, RsaPrivateKey, RsaPublicKey, SaltLength};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::kat::{self, Record};

/// SplitMix64, for reproducible blinding and keys. Not a secure generator.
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

fn number(record: &Record, key: &str) -> usize {
    text(record, key)
        .parse()
        .unwrap_or_else(|_| panic!("line {}: bad `{key}`", record.line))
}

fn algorithm(record: &Record, key: &str) -> Algorithm {
    let name = text(record, key);
    Algorithm::from_name(name).unwrap_or_else(|| panic!("line {}: hash {name}", record.line))
}

/// The digest of `message`, or zeros of the nominal length for SHAKE, which
/// RSA signatures refuse before they read the digest.
fn digest(algorithm: Algorithm, message: &[u8]) -> Vec<u8> {
    if algorithm.is_xof() {
        return vec![0; algorithm.output_len()];
    }
    let mut hasher = Hasher::new(algorithm);
    hasher.update(message);
    let mut out = vec![0u8; algorithm.output_len()];
    hasher
        .finalize_into(&mut out)
        .unwrap_or_else(|err| panic!("{}: {err}", algorithm.name()));
    out
}

/// The value without leading zero bytes, for comparing integers.
fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// Runs `check` on every record and fails with every mismatch.
fn check_all(file: &str, mut check: impl FnMut(&Record) -> Option<String>) -> usize {
    let all = records(file);
    let failures: Vec<String> = all
        .iter()
        .filter_map(|r| check(r).map(|why| format!("line {}: {why}", r.line)))
        .collect();
    assert!(
        failures.is_empty(),
        "{file}: {} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
    all.len()
}

/// Verifies the record's signature over its message the way its fields say:
/// `sigType` or `padding` (pkcs1v1.5 or pkcs1, or pss), and for PSS the salt
/// length from `saltLen` or `sLen` and the MGF1 hash from `mgfSha` (the
/// message hash when absent).
fn verify(record: &Record, salt_length: Option<SaltLength>) -> Result<(), Error> {
    let key = RsaPublicKey::new(&bytes(record, "n"), &bytes(record, "e"))?;
    let hash = record.get("hashAlg").map_or_else(
        || algorithm(record, "sha"),
        |_| algorithm(record, "hashAlg"),
    );
    let message = bytes(
        record,
        if record.get("msg").is_some() {
            "msg"
        } else {
            "message"
        },
    );
    let signature = bytes(
        record,
        if record.get("sig").is_some() {
            "sig"
        } else {
            "signature"
        },
    );
    let digest = digest(hash, &message);
    let padding = record.get("sigType").or(record.get("padding"));
    if matches!(padding, Some("pkcs1v1.5" | "pkcs1")) {
        return key.verify_pkcs1v15(hash, &digest, &signature);
    }
    let mgf1 = record
        .get("mgfSha")
        .map_or(hash, |_| algorithm(record, "mgfSha"));
    let exact = SaltLength::Exact(number(
        record,
        if record.get("sLen").is_some() {
            "sLen"
        } else {
            "saltLen"
        },
    ));
    let params = PssParams::new(hash)
        .with_mgf1_digest(mgf1)
        .with_salt_length(salt_length.unwrap_or(exact));
    key.verify_pss(&params, &digest, &signature)
}

#[test]
fn acvp_keygen_crt_values_match() {
    let mut rng = TestRng(1);
    let count = check_all("rsa/acvp-keygen.kat", |r| {
        if text(r, "testType") == "GDT" {
            // No expected values: the module generates a key of the group's
            // size, and it must pass its own checks.
            let bits = number(r, "modulo");
            let key = match RsaPrivateKey::generate(bits, &F4, &mut rng) {
                Ok(key) => key,
                Err(err) => return Some(format!("generate({bits}): {err}")),
            };
            return match key.check(&mut rng) {
                Ok(()) if key.public_key().bits() == bits => None,
                result => Some(format!("{bits}-bit key: {result:?}")),
            };
        }
        let key = match RsaPrivateKey::from_primes(&bytes(r, "p"), &bytes(r, "q"), &bytes(r, "e")) {
            Ok(key) => key,
            Err(err) => return Some(format!("from_primes: {err}")),
        };
        let pairs = [
            ("n", key.public_key().n()),
            ("dmp1", key.dp().to_vec()),
            ("dmq1", key.dq().to_vec()),
            ("iqmp", key.qinv().to_vec()),
        ];
        if let Some((name, _)) = pairs
            .iter()
            .find(|(name, got)| trim(got) != trim(&bytes(r, name)))
        {
            return Some(format!("{name} differs"));
        }
        let crt = [bytes(r, "dmp1"), bytes(r, "dmq1"), bytes(r, "iqmp")];
        let rebuilt = RsaPrivateKey::from_components(
            &bytes(r, "n"),
            &bytes(r, "e"),
            &key.d(),
            &[&bytes(r, "p"), &bytes(r, "q")],
            Some([&crt[0], &crt[1], &crt[2]]),
        );
        match rebuilt.and_then(|key| key.check(&mut rng)) {
            Ok(()) => None,
            Err(err) => Some(format!("from_components and check: {err}")),
        }
    });
    eprintln!("ACVP keyGen: {count} records");
}

#[test]
fn acvp_siggen_signatures_verify() {
    let mut shake = 0;
    let count = check_all("rsa/acvp-siggen.kat", |r| {
        let hash = algorithm(r, "hashAlg");
        match (hash.is_xof(), verify(r, None)) {
            (false, Ok(())) => None,
            (true, Err(Error::UnsupportedDigest(refused))) if refused == hash => {
                shake += 1;
                None
            }
            (_, result) => Some(format!("{}: {result:?}", hash.name())),
        }
    });
    eprintln!(
        "ACVP sigGen: {count} records, {shake} SHAKE records refused as OpenSSL refuses them"
    );
}

#[test]
fn acvp_sigver_matches_test_passed() {
    let mut shake = 0;
    let count = check_all("rsa/acvp-sigver.kat", |r| {
        let hash = algorithm(r, "hashAlg");
        let result = verify(r, None);
        if hash.is_xof() {
            shake += 1;
            return (result != Err(Error::UnsupportedDigest(hash)))
                .then(|| format!("SHAKE: {result:?}"));
        }
        let want = text(r, "testPassed") == "true";
        (result.is_ok() != want).then(|| format!("{}: {result:?}", text(r, "reason")))
    });
    eprintln!(
        "ACVP sigVer: {count} records, {shake} SHAKE records refused as OpenSSL refuses them"
    );
}

#[test]
fn acvp_signature_primitive_matches() {
    let mut rng = TestRng(2);
    check_all("rsa/acvp-sigprim.kat", |r| {
        let crt = [bytes(r, "dmp1"), bytes(r, "dmq1"), bytes(r, "iqmp")];
        let crt = (text(r, "keyMode") == "crt").then(|| [&crt[0][..], &crt[1][..], &crt[2][..]]);
        let key = match RsaPrivateKey::from_components(
            &bytes(r, "n"),
            &bytes(r, "e"),
            &bytes(r, "d"),
            &[&bytes(r, "p"), &bytes(r, "q")],
            crt,
        ) {
            Ok(key) => key,
            Err(err) => return Some(format!("from_components: {err}")),
        };
        let result = key.sign_raw(&bytes(r, "message"), &mut rng);
        match (text(r, "testPassed"), result) {
            ("true", Ok(signature)) if signature == bytes(r, "signature") => None,
            ("false", Err(Error::MessageOutOfRange)) => None,
            (want, got) => Some(format!("testPassed {want}: {got:?}")),
        }
    });
}

const WYCHEPROOF_PKCS1: [&str; 5] = [
    "signature-2048-sha256",
    "signature-2048-sha512-256",
    "signature-2048-sha3-256",
    "signature-3072-sha384",
    "signature-4096-sha512",
];

const WYCHEPROOF_PSS: [&str; 7] = [
    "pss-2048-sha256-mgf1-0",
    "pss-2048-sha256-mgf1-32",
    "pss-2048-sha256-mgf1sha1-20",
    "pss-2048-sha512-224-mgf1-28",
    "pss-3072-sha256-mgf1-32",
    "pss-4096-sha512-mgf1-64",
    "pss-misc",
];

/// Valid vectors must verify and invalid ones must not. Acceptable ones
/// (PKCS#1 v1.5 DigestInfo without its NULL) are rejected, as OpenSSL
/// rejects them; rsa_oracle.rs checks that against the oracles. With an
/// auto-detected salt length, the vectors that are invalid only because
/// their salt length changed ("s_len changed to ...") verify.
fn wycheproof(file: &str, salt_length: Option<SaltLength>) -> usize {
    check_all(&format!("rsa/wycheproof-{file}.kat"), |r| {
        let result = verify(r, salt_length);
        let other_salt = text(r, "comment").starts_with("s_len changed to ");
        let want =
            text(r, "result") == "valid" || (salt_length == Some(SaltLength::Auto) && other_salt);
        (result.is_ok() != want).then(|| {
            format!(
                "tcId {} ({}, {}): {result:?}",
                text(r, "tcId"),
                text(r, "result"),
                text(r, "flags")
            )
        })
    })
}

#[test]
fn wycheproof_pkcs1v15_verification() {
    for file in WYCHEPROOF_PKCS1 {
        eprintln!("Wycheproof {file}: {} records", wycheproof(file, None));
    }
}

#[test]
fn wycheproof_pss_verification_with_the_exact_salt_length() {
    for file in WYCHEPROOF_PSS {
        eprintln!("Wycheproof {file}: {} records", wycheproof(file, None));
    }
}

#[test]
fn wycheproof_pss_verification_with_auto_detected_salt_length() {
    for file in WYCHEPROOF_PSS {
        wycheproof(file, Some(SaltLength::Auto));
    }
}

/// `n - s` at `n`'s length, for a signature `s` below `n`.
fn complement(n: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; n.len()];
    let mut borrow = 0i16;
    for i in (0..n.len()).rev() {
        let diff = i16::from(n[i]) - i16::from(s[i]) - borrow;
        out[i] = diff.rem_euclid(256) as u8;
        borrow = i16::from(diff < 0);
    }
    out
}

/// CAVP's X9.31 signatures, each the smaller of `s` and `n - s`: the key
/// built from the record's parts signs each message to the same bytes, and
/// the signature verifies as given and as its complement, and not over
/// another digest.
#[test]
fn cavp_x931_signatures_match() {
    let mut rng = TestRng(9);
    let mut sent = [false; 2];
    let count = check_all("cavp/rsa-x931-siggen.kat", |r| {
        let hash = algorithm(r, "SHAAlg");
        let (n, e, d) = (bytes(r, "n"), bytes(r, "e"), bytes(r, "d"));
        let (p, q) = (bytes(r, "p"), bytes(r, "q"));
        let expected = bytes(r, "S");
        let mut digest = digest(hash, &bytes(r, "Msg"));
        let key = match RsaPrivateKey::from_components(&n, &e, &d, &[&p, &q], None) {
            Ok(key) => key,
            Err(err) => return Some(format!("key: {err}")),
        };
        let public = key.public_key();
        let ours = key.sign_x931(hash, &digest, &mut rng);
        if ours.as_deref() != Ok(&expected) {
            return Some(format!("{} signature: {ours:02x?}", hash.name()));
        }
        let raw = match public.verify_raw(&expected) {
            Ok(raw) => raw,
            Err(err) => return Some(format!("raw: {err}")),
        };
        sent[usize::from(raw.last().is_some_and(|b| b & 0x0f != 0x0c))] = true;
        for signature in [expected.clone(), complement(&n, &expected)] {
            if let Err(err) = public.verify_x931(hash, &digest, &signature) {
                return Some(format!("{} verify: {err}", hash.name()));
            }
        }
        digest[0] ^= 1;
        (public.verify_x931(hash, &digest, &expected) != Err(Error::InvalidSignature))
            .then(|| "verifies over another digest".to_string())
    });
    assert_eq!(count, 40);
    assert_eq!(sent, [true, true], "the vectors send both s and n - s");
}
