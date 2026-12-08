//! X448 (RFC 7748): known-answer tests from RFC 7748, Wycheproof, and NIST
//! ACVP, and differential tests against the `openssl` oracles.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;

use oxi_ssl::pkey::x448::{self, Error, PrivateKey, PublicKey};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::{self, Record};
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

const LEN: usize = 56;

fn load(path: &str) -> Vec<Record> {
    kat::load(path).unwrap_or_else(|err| panic!("{err}"))
}

fn array(record: &Record, key: &str) -> [u8; LEN] {
    let bytes = record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: no hex field {key}", record.line));
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("line {}: {key} is not {LEN} bytes", record.line))
}

fn field<'a>(record: &'a Record, key: &str) -> &'a str {
    record
        .get(key)
        .unwrap_or_else(|| panic!("line {}: no field {key}", record.line))
}

#[test]
fn rfc7748_function_vectors() {
    let records: Vec<_> = load("rfc7748/x448.kat")
        .into_iter()
        .filter(|r| r.get("kind") == Some("function"))
        .collect();
    assert_eq!(records.len(), 2);
    for record in &records {
        let mut out = [0u8; LEN];
        x448::x448(&array(record, "scalar"), &array(record, "u"), &mut out);
        assert_eq!(
            to_hex(&out),
            field(record, "output"),
            "line {}",
            record.line
        );
    }
}

fn iterate(record: &Record) -> [u8; LEN] {
    let iterations = record.number("iterations").unwrap_or_default();
    let mut k = array(record, "start");
    let mut u = k;
    for _ in 0..iterations {
        let mut next = [0u8; LEN];
        x448::x448(&k, &u, &mut next);
        u = k;
        k = next;
    }
    k
}

fn iteration_record(iterations: &str) -> Record {
    let records: Vec<_> = load("rfc7748/x448.kat")
        .into_iter()
        .filter(|r| r.get("kind") == Some("iterate") && r.get("iterations") == Some(iterations))
        .collect();
    assert_eq!(records.len(), 1, "{iterations} iterations");
    records.into_iter().next().unwrap_or_default()
}

#[test]
fn rfc7748_one_iteration() {
    let record = iteration_record("1");
    assert_eq!(to_hex(&iterate(&record)), field(&record, "output"));
}

#[test]
fn rfc7748_thousand_iterations() {
    let record = iteration_record("1000");
    assert_eq!(to_hex(&iterate(&record)), field(&record, "output"));
}

#[test]
#[ignore = "runs X448 a million times"]
fn rfc7748_million_iterations() {
    let record = iteration_record("1000000");
    assert_eq!(to_hex(&iterate(&record)), field(&record, "output"));
}

#[test]
fn rfc7748_diffie_hellman() {
    let records: Vec<_> = load("rfc7748/x448.kat")
        .into_iter()
        .filter(|r| r.get("kind") == Some("dh"))
        .collect();
    assert_eq!(records.len(), 1);
    for record in &records {
        let alice = PrivateKey::from_bytes(&array(record, "alice_private"));
        let bob = PrivateKey::from_bytes(&array(record, "bob_private"));
        assert_eq!(
            to_hex(alice.public_key().as_bytes()),
            field(record, "alice_public")
        );
        assert_eq!(
            to_hex(bob.public_key().as_bytes()),
            field(record, "bob_public")
        );
        let from_alice = alice
            .diffie_hellman(&bob.public_key())
            .map(|s| to_hex(s.as_bytes()));
        let from_bob = bob
            .diffie_hellman(&alice.public_key())
            .map(|s| to_hex(s.as_bytes()));
        assert_eq!(from_alice.as_deref(), Ok(field(record, "shared")));
        assert_eq!(from_bob.as_deref(), Ok(field(record, "shared")));
    }
}

#[test]
fn diffie_hellman_refuses_zero_shared_secret() {
    let key = PrivateKey::from_bytes(&[0x42; LEN]);
    let result = key.diffie_hellman(&PublicKey::from_bytes(&[0; LEN]));
    assert_eq!(result.map(|s| *s.as_bytes()), Err(Error::ZeroSharedSecret));
}

/// Wycheproof marks a zero shared secret "acceptable". OpenSSL refuses it
/// (see `oracle_agrees_on_every_wycheproof_vector`), so `diffie_hellman` does
/// too, while the raw function still returns the zeros RFC 7748 specifies.
#[test]
fn wycheproof_vectors() {
    let records = load("wycheproof/x448_test.kat");
    assert_eq!(records.len(), 510);
    for record in &records {
        let flags = field(record, "flags");
        if field(record, "result") == "invalid" {
            // PublicKeyTooLong: a key that `PublicKey`'s array cannot hold.
            assert!(
                flags.contains("PublicKeyTooLong"),
                "tcId {}",
                field(record, "tcId")
            );
            assert_ne!(record.bytes("public").map(|b| b.len()), Some(LEN));
            continue;
        }
        let private = array(record, "private");
        let public = array(record, "public");
        let shared = field(record, "shared");
        let tc = field(record, "tcId");
        let mut out = [0u8; LEN];
        x448::x448(&private, &public, &mut out);
        assert_eq!(to_hex(&out), shared, "tcId {tc}");
        let dh = PrivateKey::from_bytes(&private)
            .diffie_hellman(&PublicKey::from_bytes(&public))
            .map(|s| to_hex(s.as_bytes()));
        if flags.split(' ').any(|f| f == "ZeroSharedSecret") {
            assert_eq!(dh, Err(Error::ZeroSharedSecret), "tcId {tc}");
        } else {
            assert_eq!(dh.as_deref(), Ok(shared), "tcId {tc}");
        }
    }
}

fn acvp(path: &str) -> Vec<Record> {
    load(path)
        .into_iter()
        .filter(|r| r.get("curve") == Some("Curve448"))
        .collect()
}

#[test]
fn acvp_key_generation() {
    let records = acvp("acvp/XECDH-keyGen-RFC7748.kat");
    assert_eq!(records.len(), 10);
    for record in &records {
        let key = PrivateKey::from_bytes(&array(record, "privateKey"));
        assert_eq!(
            to_hex(key.public_key().as_bytes()),
            field(record, "publicKey").to_lowercase(),
            "tcId {}",
            field(record, "tcId")
        );
    }
}

/// ACVP rejects public keys only for their length, which `PublicKey`'s
/// fixed-size array rules out.
#[test]
fn acvp_key_verification() {
    let records = acvp("acvp/XECDH-keyVer-RFC7748.kat");
    assert_eq!(records.len(), 16);
    for record in &records {
        let bytes = record.bytes("publicKey").unwrap_or_default();
        let accepted = <[u8; LEN]>::try_from(bytes.as_slice())
            .map(|b| PublicKey::from_bytes(&b))
            .is_ok();
        assert_eq!(
            accepted,
            field(record, "testPassed") == "true",
            "tcId {}",
            field(record, "tcId")
        );
    }
}

#[test]
fn acvp_shared_secret() {
    let records = acvp("acvp/XECDH-SSC-RFC7748.kat");
    assert_eq!(records.len(), 25);
    for record in &records {
        let tc = field(record, "tcId");
        assert_eq!(field(record, "testPassed"), "true", "tcId {tc}");
        let iut = PrivateKey::from_bytes(&array(record, "privateIut"));
        let server = PrivateKey::from_bytes(&array(record, "privateServer"));
        let z = field(record, "z").to_lowercase();
        assert_eq!(
            to_hex(iut.public_key().as_bytes()),
            field(record, "publicIut").to_lowercase()
        );
        let from_iut = iut.diffie_hellman(&PublicKey::from_bytes(&array(record, "publicServer")));
        let from_server =
            server.diffie_hellman(&PublicKey::from_bytes(&array(record, "publicIut")));
        assert_eq!(
            from_iut.map(|s| to_hex(s.as_bytes())).as_deref(),
            Ok(z.as_str()),
            "tcId {tc}"
        );
        assert_eq!(
            from_server.map(|s| to_hex(s.as_bytes())).as_deref(),
            Ok(z.as_str()),
            "tcId {tc}"
        );
    }
}

// Differential tests. Each writes its key files under CARGO_TARGET_TMPDIR.

fn scratch(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("x448-{}-{name}", std::process::id()))
}

/// Runs the oracle and returns its stdout, or `None` when it exits non-zero.
fn run(oracle: &Oracle, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new(&oracle.path)
        .args(args)
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    out.status.success().then_some(out.stdout)
}

fn oracles_or_skip(test: &str) -> Vec<Oracle> {
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    found
}

/// The DER prefixes the oracle writes before the raw key in PKCS#8 and SPKI.
struct Der {
    pkcs8: Vec<u8>,
    spki: Vec<u8>,
}

/// A key pair the oracle generated: its DER files and raw bytes.
struct OracleKey {
    private: [u8; LEN],
    public: [u8; LEN],
    der: Der,
}

fn oracle_key(oracle: &Oracle, tag: &str) -> OracleKey {
    let key = scratch(&format!("{tag}-genpkey.der"));
    let key_path = key.to_str().unwrap_or_default();
    let pkcs8 = run(
        oracle,
        &["genpkey", "-algorithm", "X448", "-outform", "DER"],
    )
    .unwrap_or_else(|| panic!("{}: genpkey failed", oracle.version));
    std::fs::write(&key, &pkcs8).unwrap_or_else(|err| panic!("{err}"));
    let spki = run(
        oracle,
        &[
            "pkey", "-inform", "DER", "-in", key_path, "-pubout", "-outform", "DER",
        ],
    )
    .unwrap_or_else(|| panic!("{}: pkey -pubout failed", oracle.version));
    let split = |der: &[u8]| -> (Vec<u8>, [u8; LEN]) {
        let (prefix, raw) = der.split_at(der.len() - LEN);
        (
            prefix.to_vec(),
            raw.try_into().unwrap_or_else(|_| panic!("short DER")),
        )
    };
    let (pkcs8_prefix, private) = split(&pkcs8);
    let (spki_prefix, public) = split(&spki);
    OracleKey {
        private,
        public,
        der: Der {
            pkcs8: pkcs8_prefix,
            spki: spki_prefix,
        },
    }
}

fn write_der(prefix: &[u8], raw: &[u8], name: &str) -> PathBuf {
    let path = scratch(name);
    std::fs::write(&path, [prefix, raw].concat()).unwrap_or_else(|err| panic!("{err}"));
    path
}

fn oracle_derive(
    oracle: &Oracle,
    der: &Der,
    private: &[u8],
    peer: &[u8],
    tag: &str,
) -> Option<Vec<u8>> {
    let key = write_der(&der.pkcs8, private, &format!("{tag}-key.der"));
    let peer_key = write_der(&der.spki, peer, &format!("{tag}-peer.der"));
    run(
        oracle,
        &[
            "pkeyutl",
            "-derive",
            "-inkey",
            key.to_str().unwrap_or_default(),
            "-keyform",
            "DER",
            "-peerkey",
            peer_key.to_str().unwrap_or_default(),
            "-peerform",
            "DER",
        ],
    )
}

/// Deterministic test bytes (SplitMix64), so a failure reproduces.
fn test_bytes(seed: u64) -> [u8; LEN] {
    let mut state = seed;
    let mut out = [0u8; LEN];
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes()[..chunk.len()]);
    }
    out
}

#[test]
fn oracle_keys_give_the_same_public_key() {
    for oracle in oracles_or_skip("oracle_keys_give_the_same_public_key") {
        for i in 0..8 {
            let key = oracle_key(&oracle, &format!("pub{i}"));
            let ours = PrivateKey::from_bytes(&key.private).public_key();
            assert_eq!(ours.as_bytes(), &key.public, "{}", oracle.version);
        }
    }
}

#[test]
fn oracle_derive_agrees_in_both_directions() {
    for oracle in oracles_or_skip("oracle_derive_agrees_in_both_directions") {
        for i in 0..8 {
            let theirs = oracle_key(&oracle, &format!("derive{i}"));
            let ours = PrivateKey::from_bytes(&test_bytes(i));
            let ours_public = ours.public_key();
            let secret = ours
                .diffie_hellman(&PublicKey::from_bytes(&theirs.public))
                .unwrap_or_else(|err| panic!("{err}"));
            let by_them = oracle_derive(
                &oracle,
                &theirs.der,
                &theirs.private,
                ours_public.as_bytes(),
                &format!("derive{i}-a"),
            );
            let by_them_with_our_key = oracle_derive(
                &oracle,
                &theirs.der,
                ours.as_bytes(),
                &theirs.public,
                &format!("derive{i}-b"),
            );
            assert_eq!(
                by_them.as_deref(),
                Some(secret.as_bytes().as_slice()),
                "{}",
                oracle.version
            );
            assert_eq!(
                by_them_with_our_key.as_deref(),
                Some(secret.as_bytes().as_slice()),
                "{}",
                oracle.version
            );
        }
    }
}

/// Every Wycheproof vector through `pkeyutl -derive`: the oracle succeeds
/// exactly when `diffie_hellman` does, with the same secret.
#[test]
fn oracle_agrees_on_every_wycheproof_vector() {
    let records = load("wycheproof/x448_test.kat");
    assert_eq!(records.len(), 510);
    for oracle in oracles_or_skip("oracle_agrees_on_every_wycheproof_vector") {
        let der = oracle_key(&oracle, "wycheproof").der;
        for record in records
            .iter()
            .filter(|r| r.get("result") != Some("invalid"))
        {
            let tc = field(record, "tcId");
            let private = array(record, "private");
            let public = array(record, "public");
            let theirs = oracle_derive(&oracle, &der, &private, &public, &format!("wp{tc}"));
            let ours = PrivateKey::from_bytes(&private)
                .diffie_hellman(&PublicKey::from_bytes(&public))
                .ok()
                .map(|s| s.as_bytes().to_vec());
            assert_eq!(
                ours,
                theirs,
                "{} tcId {tc} ({})",
                oracle.version,
                field(record, "flags")
            );
        }
    }
}
