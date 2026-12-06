//! Known-answer tests of finite-field Diffie-Hellman.
//!
//! - `rfc-groups/dh.kat`: the p, g, and q of every named group as RFC 7919,
//!   RFC 3526, and RFC 5114 print them, and RFC 7919's recommended private
//!   key lengths, against the module's constants.
//! - `acvp/kas-ffc-ssc.kat`: NIST ACVP KAS-FFC-SSC (SP 800-56A Rev. 3)
//!   dhEphem tests on ffdhe2048 and on FB parameters (2048-bit p, 224-bit
//!   q): each party's public key from its private key, and the shared
//!   secret z, which a failing test changes.
//! - `acvp/kas-ffc-dhstatic.kat`: KAS-FFC dhStatic tests, whose z is the
//!   shared secret under each key derivation; their key derivation is not
//!   tested here.
//! - `acvp/safeprimes-keygen.kat` and `acvp/safeprimes-keyver.kat`: ACVP
//!   safePrimes key generation and verification on ffdhe2048 and
//!   MODP-2048.

#![forbid(unsafe_code)]

use oxi_ssl::pkey::dh::{Group, Params, PrivateKey, PublicKey};
use oxi_ssl_conformance::kat::{self, Record};

fn load(path: &str) -> Vec<Record> {
    kat::load(path).unwrap_or_else(|err| panic!("{err}"))
}

fn bytes(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .or_else(|| {
            let value = record.get(key)?;
            oxi_ssl_conformance::hex(&format!("0{value}"))
        })
        .unwrap_or_else(|| panic!("line {}: no hex {key}", record.line))
}

/// `bytes` without leading zeros.
fn trimmed(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    &bytes[zeros..]
}

#[test]
fn group_constants_match_the_rfcs() {
    let records = load("rfc-groups/dh.kat");
    let mut seen = Vec::new();
    for record in &records {
        let name = record.get("name").expect("name");
        let group = Group::from_name(name).unwrap_or_else(|| panic!("{name} is a group"));
        let params = group.params();
        assert_eq!(params.group(), Some(group));
        assert_eq!(
            trimmed(&params.p()),
            trimmed(&bytes(record, "p")),
            "{name} p"
        );
        assert_eq!(
            trimmed(&params.g()),
            trimmed(&bytes(record, "g")),
            "{name} g"
        );
        let q = params.q().expect("a named group knows q");
        assert_eq!(trimmed(&q), trimmed(&bytes(record, "q")), "{name} q");
        if let Some(exponent) = record.number("exponent_bits") {
            assert_eq!(group.default_private_bits() as u64, exponent, "{name}");
        }
        seen.push(group);
    }
    assert_eq!(seen, Group::ALL);
}

/// The parameters of an ACVP group, with `field` naming their fields.
fn acvp_params(record: &Record, prefix: &str) -> Params {
    let field = |name: &str| bytes(record, &format!("{prefix}{name}"));
    Params::new(&field("p"), &field("g"), Some(&field("q"))).expect("the vector's parameters")
}

/// Checks one agreement: each party's public key, and whether our `Z`
/// equals the vector's.
fn agreement(record: &Record, kind: &str) -> bool {
    let params = acvp_params(record, "");
    let ours = PrivateKey::from_bytes(&params, &bytes(record, &format!("{kind}PrivateIut")))
        .expect("the IUT's private key");
    assert_eq!(
        trimmed(&ours.public_key().to_bytes()),
        trimmed(&bytes(record, &format!("{kind}PublicIut"))),
        "line {}",
        record.line
    );
    let server = PrivateKey::from_bytes(&params, &bytes(record, &format!("{kind}PrivateServer")))
        .expect("the server's private key");
    let server_public = bytes(record, &format!("{kind}PublicServer"));
    assert_eq!(
        trimmed(&server.public_key().to_bytes()),
        trimmed(&server_public)
    );
    let peer = PublicKey::new(&params, &server_public).expect("the server's public key");
    let z = ours.diffie_hellman(&peer).expect("agrees");
    let theirs = server.diffie_hellman(ours.public_key()).expect("agrees");
    assert_eq!(z.as_bytes(), theirs.as_bytes());
    assert_eq!(z.as_bytes().len(), params.size());
    z.as_bytes() == bytes(record, "z")
}

#[test]
fn kas_ffc_ssc_dh_ephemeral() {
    let records = load("acvp/kas-ffc-ssc.kat");
    let mut groups = std::collections::BTreeSet::new();
    for record in &records {
        let passed = record.get("testPassed") == Some("true");
        assert_eq!(
            agreement(record, "ephemeral"),
            passed,
            "line {}",
            record.line
        );
        groups.insert(
            record
                .get("domainParameterGenerationMode")
                .unwrap_or_default(),
        );
    }
    assert_eq!(records.len(), 10);
    assert_eq!(groups.into_iter().collect::<Vec<_>>(), ["FB", "ffdhe2048"]);
}

#[test]
fn kas_ffc_dh_static_shared_secrets() {
    let records = load("acvp/kas-ffc-dhstatic.kat");
    for record in &records {
        assert!(agreement(record, "static"), "line {}", record.line);
    }
    assert_eq!(records.len(), 22);
}

/// The group an ACVP safePrimes test names.
fn safe_prime_group(record: &Record) -> Group {
    match record.get("safePrimeGroup") {
        Some("ffdhe2048") => Group::Ffdhe2048,
        Some("MODP-2048") => Group::Modp2048,
        other => panic!("line {}: group {other:?}", record.line),
    }
}

#[test]
fn safe_primes_key_generation() {
    let records = load("acvp/safeprimes-keygen.kat");
    for record in &records {
        let params = safe_prime_group(record).params();
        let key = PrivateKey::from_bytes(&params, &bytes(record, "x")).expect("loads");
        assert_eq!(
            key.public_key().to_bytes(),
            bytes(record, "y"),
            "line {}",
            record.line
        );
    }
    assert_eq!(records.len(), 6);
}

#[test]
fn safe_primes_key_verification() {
    let records = load("acvp/safeprimes-keyver.kat");
    let mut failures = 0;
    for record in &records {
        let group = safe_prime_group(record);
        let params = acvp_params(record, "domainParameters.");
        assert_eq!(params.group(), Some(group));
        let y = bytes(record, "y");
        let valid = PrivateKey::from_bytes(&params, &bytes(record, "x"))
            .is_ok_and(|key| trimmed(&key.public_key().to_bytes()) == trimmed(&y));
        let passed = record.get("testPassed") == Some("true");
        assert_eq!(valid, passed, "line {}", record.line);
        failures += usize::from(!passed);
    }
    assert_eq!((records.len(), failures), (20, 6));
}
