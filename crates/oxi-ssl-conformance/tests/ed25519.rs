//! Ed25519, Ed25519ctx, and Ed25519ph (RFC 8032): known-answer tests from
//! RFC 8032, Wycheproof, and NIST ACVP, the speccheck cases, crafted edge
//! cases for each verification rule OpenSSL applies, and differential tests
//! against the `openssl` oracles.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use oxi_ssl::pkey::ed25519::{Error, SigningKey, VerifyingKey};
use oxi_ssl::rand::{Rng, SystemRng};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::{self, Record};
use oxi_ssl_conformance::{Oracle, hex, oracles, to_hex};

const KEY: usize = 32;
const SIG: usize = 64;

/// The DER OpenSSL writes before the raw key in PKCS#8 and SPKI (RFC 8410).
const PKCS8_PREFIX: &str = "302e020100300506032b657004220420";
const SPKI_PREFIX: &str = "302a300506032b6570032100";

fn load(path: &str) -> Vec<Record> {
    kat::load(path).unwrap_or_else(|err| panic!("{err}"))
}

fn field<'a>(record: &'a Record, key: &str) -> &'a str {
    record
        .get(key)
        .unwrap_or_else(|| panic!("line {}: no field {key}", record.line))
}

fn bytes(record: &Record, key: &str) -> Vec<u8> {
    record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: no hex field {key}", record.line))
}

fn array<const N: usize>(record: &Record, key: &str) -> [u8; N] {
    bytes(record, key)
        .try_into()
        .unwrap_or_else(|_| panic!("line {}: {key} is not {N} bytes", record.line))
}

/// Which of the three schemes, with its context.
#[derive(Clone, Copy, Debug)]
enum Scheme<'a> {
    Pure,
    Ctx(&'a [u8]),
    Ph(&'a [u8]),
}

fn sign(key: &SigningKey, scheme: Scheme<'_>, msg: &[u8]) -> Result<[u8; SIG], Error> {
    match scheme {
        Scheme::Pure => Ok(key.sign(msg)),
        Scheme::Ctx(context) => key.sign_ctx(msg, context),
        Scheme::Ph(context) => key.sign_prehash(msg, context),
    }
}

/// Our verdict on a public key, message, and signature of any lengths: a
/// public key or signature of the wrong length is refused, as it would be
/// at the array boundary.
fn verifies(public: &[u8], scheme: Scheme<'_>, msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(public), Ok(sig)) = (<[u8; KEY]>::try_from(public), <[u8; SIG]>::try_from(sig)) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&public) else {
        return false;
    };
    match scheme {
        Scheme::Pure => key.verify(msg, &sig),
        Scheme::Ctx(context) => key.verify_ctx(msg, context, &sig),
        Scheme::Ph(context) => key.verify_prehash(msg, context, &sig),
    }
    .is_ok()
}

#[test]
fn rfc8032_vectors() {
    let records = load("rfc8032/ed25519.kat");
    assert_eq!(records.len(), 10);
    for record in &records {
        let name = field(record, "name");
        let context = record.bytes("context").unwrap_or_default();
        let scheme = match field(record, "algorithm") {
            "Ed25519" => Scheme::Pure,
            "Ed25519ctx" => Scheme::Ctx(&context),
            "Ed25519ph" => Scheme::Ph(&context),
            other => panic!("{name}: unknown algorithm {other}"),
        };
        let key = SigningKey::from_seed(&array(record, "secret"));
        let public = key.verifying_key();
        assert_eq!(to_hex(public.as_bytes()), field(record, "public"), "{name}");
        let msg = bytes(record, "message");
        let sig = sign(&key, scheme, &msg).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(to_hex(&sig), field(record, "signature"), "{name}");
        assert!(verifies(public.as_bytes(), scheme, &msg, &sig), "{name}");
        for i in [0, 31, 32, 63] {
            let mut bad = sig;
            bad[i] ^= 1;
            assert!(
                !verifies(public.as_bytes(), scheme, &msg, &bad),
                "{name}: byte {i}"
            );
        }
    }
}

/// Wycheproof marks its 29 small-order and mixed-order public keys
/// "acceptable". Each of those signatures satisfies the cofactorless
/// equation, so OpenSSL accepts all of them, and so do we
/// (`oracle_agrees_on_every_vector` checks each against OpenSSL).
#[test]
fn wycheproof_vectors() {
    let records = load("wycheproof/ed25519_test.kat");
    assert_eq!(records.len(), 210);
    let mut acceptable = 0;
    for record in &records {
        let tc = field(record, "tcId");
        let ok = verifies(
            &bytes(record, "publicKey.pk"),
            Scheme::Pure,
            &bytes(record, "msg"),
            &bytes(record, "sig"),
        );
        let flags = field(record, "flags");
        match field(record, "result") {
            "valid" => assert!(ok, "tcId {tc}"),
            "invalid" => assert!(!ok, "tcId {tc} ({flags})"),
            _ => {
                assert!(ok, "tcId {tc} ({flags})");
                acceptable += 1;
            }
        }
    }
    assert_eq!(acceptable, 29);
}

fn acvp(path: &str) -> Vec<Record> {
    load(path)
        .into_iter()
        .filter(|r| r.get("curve") == Some("ED-25519"))
        .collect()
}

#[test]
fn acvp_key_generation() {
    let records = acvp("acvp/EDDSA-KeyGen-1.0.kat");
    assert_eq!(records.len(), 3);
    for record in &records {
        let key = SigningKey::from_seed(&array(record, "d"));
        assert_eq!(
            to_hex(key.verifying_key().as_bytes()),
            field(record, "q").to_lowercase(),
            "tcId {}",
            field(record, "tcId")
        );
    }
}

#[test]
fn acvp_key_verification() {
    let records = acvp("acvp/EDDSA-KeyVer-1.0.kat");
    assert_eq!(records.len(), 4);
    for record in &records {
        let accepted = VerifyingKey::from_bytes(&array(record, "q")).is_ok();
        assert_eq!(
            accepted,
            field(record, "testPassed") == "true",
            "tcId {} ({})",
            field(record, "tcId"),
            field(record, "reason")
        );
    }
}

#[test]
fn acvp_signature_generation() {
    let records = acvp("acvp/EDDSA-SigGen-1.0.kat");
    assert_eq!(records.len(), 84);
    for record in &records {
        let tc = field(record, "tcId");
        let context = bytes(record, "context");
        let scheme = match (field(record, "preHash"), context.is_empty()) {
            ("true", _) => Scheme::Ph(&context),
            ("false", true) => Scheme::Pure,
            _ => Scheme::Ctx(&context),
        };
        let key = SigningKey::from_seed(&array(record, "d"));
        assert_eq!(
            to_hex(key.verifying_key().as_bytes()),
            field(record, "q").to_lowercase(),
            "tcId {tc}"
        );
        let sig = sign(&key, scheme, &bytes(record, "message"))
            .unwrap_or_else(|err| panic!("tcId {tc}: {err}"));
        assert_eq!(
            to_hex(&sig),
            field(record, "signature").to_lowercase(),
            "tcId {tc}"
        );
    }
}

#[test]
fn acvp_signature_verification() {
    let records = acvp("acvp/EDDSA-SigVer-1.0.kat");
    assert_eq!(records.len(), 10);
    for record in &records {
        let scheme = match field(record, "preHash") {
            "true" => Scheme::Ph(&[]),
            _ => Scheme::Pure,
        };
        let ok = verifies(
            &bytes(record, "q"),
            scheme,
            &bytes(record, "message"),
            &bytes(record, "signature"),
        );
        assert_eq!(
            ok,
            field(record, "testPassed") == "true",
            "tcId {} ({})",
            field(record, "tcId"),
            field(record, "reason")
        );
    }
}

/// The twelve cases of "Taming the many EdDSAs" (Chalkias, Garillot,
/// Nikolaenko, 2020). OpenSSL accepts cases 0 to 3 and 11, the paper's row
/// for OpenSSL 3.0, which `oracle_agrees_on_every_vector` confirms.
#[test]
fn speccheck_cases() {
    let records = load("speccheck/cases.kat");
    assert_eq!(records.len(), 12);
    let accepted: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            verifies(
                &bytes(r, "public"),
                Scheme::Pure,
                &bytes(r, "msg"),
                &bytes(r, "sig"),
            )
        })
        .map(|(i, _)| i)
        .collect();
    assert_eq!(accepted, [0, 1, 2, 3, 11]);
}

// Crafted edge cases: one list per rule OpenSSL applies, each case with the
// verdict OpenSSL gives (`oracle_agrees_on_every_vector` checks each).

/// S must be below L: neither S + L nor S with bit 255 set verifies.
const S_BELOW_ORDER: &[(&str, bool)] = &[
    ("valid", true),
    ("s_plus_order", false),
    ("s_top_bit", false),
];

/// The public key's y-coordinate is taken modulo p: y + p decodes to the
/// same point, and the bytes as given are hashed.
const PUBLIC_KEY_Y_MODULO_P: &[(&str, bool)] = &[
    ("a_order1_y_plus_p_kills", true),
    ("a_order4_y_plus_p_kills", true),
    ("a_order4_y_plus_p_survives", false),
];

/// The sign bit of a public key with x = 0 is ignored.
const PUBLIC_KEY_SIGN_OF_ZERO_X: &[(&str, bool)] = &[
    ("a_order1_sign_bit_kills", true),
    ("a_order2_sign_bit_kills", true),
    ("a_order2_sign_bit_survives", false),
];

/// A small-order public key is accepted, and the cofactorless equation holds
/// only when [k] kills it.
const SMALL_ORDER_PUBLIC_KEY_COFACTORLESS: &[(&str, bool)] = &[
    ("a_order1_kills", true),
    ("a_order2_kills", true),
    ("a_order2_survives", false),
    ("a_order4_kills", true),
    ("a_order4_survives", false),
    ("a_order8_kills", true),
    ("a_order8_survives", false),
];

/// R is compared as bytes with the canonical encoding of [S]B - [k]A, so the
/// identity verifies as R only in its canonical encoding.
const R_CANONICAL_BYTES: &[(&str, bool)] = &[
    ("r_order1", true),
    ("r_order1_sign_bit", false),
    ("r_order1_y_plus_p", false),
];

/// An R of small order other than the identity never verifies.
const SMALL_ORDER_R: &[(&str, bool)] = &[
    ("r_order2", false),
    ("r_order2_sign_bit", false),
    ("r_order4", false),
    ("r_order4_y_plus_p", false),
    ("r_order8", false),
];

/// A mixed-order public key or R fails the cofactorless equation.
const MIXED_ORDER: &[(&str, bool)] = &[("a_mixed_order", false), ("r_mixed_order", false)];

const CRAFTED_RULES: &[&[(&str, bool)]] = &[
    S_BELOW_ORDER,
    PUBLIC_KEY_Y_MODULO_P,
    PUBLIC_KEY_SIGN_OF_ZERO_X,
    SMALL_ORDER_PUBLIC_KEY_COFACTORLESS,
    R_CANONICAL_BYTES,
    SMALL_ORDER_R,
    MIXED_ORDER,
];

fn crafted() -> Vec<Record> {
    let records = load("crafted/ed25519_edge.kat");
    assert_eq!(records.len(), 26);
    records
}

fn check_crafted(rule: &[(&str, bool)]) {
    let records = crafted();
    for &(case, expected) in rule {
        let record = records
            .iter()
            .find(|r| r.get("case") == Some(case))
            .unwrap_or_else(|| panic!("no crafted case {case}"));
        let ok = verifies(
            &bytes(record, "public"),
            Scheme::Pure,
            &bytes(record, "msg"),
            &bytes(record, "sig"),
        );
        assert_eq!(ok, expected, "{case}: {}", field(record, "note"));
    }
}

#[test]
fn s_must_be_below_the_group_order() {
    check_crafted(S_BELOW_ORDER);
}

#[test]
fn public_key_y_is_taken_modulo_p() {
    check_crafted(PUBLIC_KEY_Y_MODULO_P);
}

#[test]
fn public_key_sign_bit_of_zero_x_is_ignored() {
    check_crafted(PUBLIC_KEY_SIGN_OF_ZERO_X);
}

#[test]
fn small_order_public_key_verifies_only_when_k_kills_it() {
    check_crafted(SMALL_ORDER_PUBLIC_KEY_COFACTORLESS);
}

#[test]
fn r_must_be_the_canonical_encoding() {
    check_crafted(R_CANONICAL_BYTES);
}

#[test]
fn small_order_r_never_verifies() {
    check_crafted(SMALL_ORDER_R);
}

#[test]
fn mixed_order_public_key_or_r_does_not_verify() {
    check_crafted(MIXED_ORDER);
}

#[test]
fn every_crafted_case_has_a_rule() {
    let in_file: BTreeSet<String> = crafted()
        .iter()
        .map(|r| field(r, "case").to_owned())
        .collect();
    let in_rules: BTreeSet<String> = CRAFTED_RULES
        .iter()
        .flat_map(|rule| rule.iter().map(|(case, _)| (*case).to_owned()))
        .collect();
    assert_eq!(in_file, in_rules);
}

#[test]
fn public_key_with_no_point_is_refused() {
    // y = 2 has no x on edwards25519.
    let mut encoding = [0u8; KEY];
    encoding[0] = 2;
    assert_eq!(
        VerifyingKey::from_bytes(&encoding),
        Err(Error::InvalidPublicKey)
    );
}

#[test]
fn ed25519ctx_needs_a_context_of_1_to_255_bytes() {
    let key = SigningKey::from_seed(&test_bytes(1));
    let public = key.verifying_key();
    let long = [7u8; 256];
    assert_eq!(key.sign_ctx(b"m", &[]), Err(Error::InvalidContext));
    assert_eq!(key.sign_ctx(b"m", &long), Err(Error::InvalidContext));
    let sig = key.sign_ctx(b"m", &long[..255]);
    let sig = sig.unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(public.verify_ctx(b"m", &long[..255], &sig), Ok(()));
    assert_eq!(
        public.verify_ctx(b"m", &[], &sig),
        Err(Error::InvalidContext)
    );
    assert_eq!(
        public.verify_ctx(b"m", &long, &sig),
        Err(Error::InvalidContext)
    );
}

#[test]
fn ed25519ph_takes_a_context_of_0_to_255_bytes() {
    let key = SigningKey::from_seed(&test_bytes(2));
    let public = key.verifying_key();
    let long = [7u8; 256];
    assert_eq!(key.sign_prehash(b"m", &long), Err(Error::InvalidContext));
    for context in [&[][..], &long[..255]] {
        let sig = key.sign_prehash(b"m", context);
        let sig = sig.unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(public.verify_prehash(b"m", context, &sig), Ok(()));
    }
    let sig = key
        .sign_prehash(b"m", &[])
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(
        public.verify_prehash(b"m", &long, &sig),
        Err(Error::InvalidContext)
    );
}

/// A signature under one scheme or context verifies under no other.
#[test]
fn schemes_and_contexts_are_separated() {
    let key = SigningKey::from_seed(&test_bytes(3));
    let public = key.verifying_key();
    let schemes = [
        Scheme::Pure,
        Scheme::Ctx(b"a"),
        Scheme::Ctx(b"b"),
        Scheme::Ph(&[]),
        Scheme::Ph(b"a"),
    ];
    for (i, &signer) in schemes.iter().enumerate() {
        let sig = sign(&key, signer, b"msg").unwrap_or_else(|err| panic!("{err}"));
        for (j, &verifier) in schemes.iter().enumerate() {
            assert_eq!(
                verifies(public.as_bytes(), verifier, b"msg", &sig),
                i == j,
                "signed {signer:?}, verified {verifier:?}"
            );
        }
    }
}

#[test]
fn generated_keys_sign_and_differ() {
    let a = SigningKey::generate(&mut SystemRng).unwrap_or_else(|err| panic!("{err}"));
    let b = SigningKey::generate(&mut SystemRng).unwrap_or_else(|err| panic!("{err}"));
    assert_ne!(a.seed(), b.seed());
    assert_ne!(a.verifying_key(), b.verifying_key());
    let sig = a.sign(b"generated");
    assert_eq!(a.verifying_key().verify(b"generated", &sig), Ok(()));
    assert_eq!(
        b.verifying_key().verify(b"generated", &sig),
        Err(Error::InvalidSignature)
    );
}

struct FailingRng;

impl Rng for FailingRng {
    fn fill_bytes(&mut self, _: &mut [u8]) -> Result<(), oxi_ssl::rand::Error> {
        Err(oxi_ssl::rand::Error::EntropyUnavailable)
    }
}

#[test]
fn generate_reports_a_failing_generator() {
    let result = SigningKey::generate(&mut FailingRng).map(|key| key.verifying_key());
    assert_eq!(
        result,
        Err(Error::Random(oxi_ssl::rand::Error::EntropyUnavailable))
    );
}

#[test]
fn debug_output_hides_the_seed() {
    let key = SigningKey::from_seed(&[0xab; KEY]);
    let shown = format!("{key:?}");
    assert!(!shown.contains("171, 171, 171"), "{shown}");
}

// Differential tests. Each writes its files under CARGO_TARGET_TMPDIR.

fn scratch(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ed25519-{}-{name}", std::process::id()))
}

fn write(name: &str, contents: &[u8]) -> String {
    let path = scratch(name);
    std::fs::write(&path, contents).unwrap_or_else(|err| panic!("{err}"));
    path.to_str().unwrap_or_default().to_owned()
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

/// Whether the oracle's `pkeyutl -rawin` reads an empty message. OpenSSL
/// 3.5's does not ("Could not allocate 0 bytes for oneshot sign/verify
/// buffer"), a limit of the command, so tests skip empty messages there.
fn reads_empty_input(oracle: &Oracle, test: &str) -> bool {
    let ok = oracle_sign(
        oracle,
        &[0; KEY],
        Scheme::Pure,
        &[],
        &format!("{test}-empty"),
    )
    .is_some();
    if !ok {
        eprintln!(
            "SKIP {test} (empty messages only): {} pkeyutl cannot read empty input",
            oracle.version
        );
    }
    ok
}

fn der(prefix: &str, raw: &[u8]) -> Vec<u8> {
    [hex(prefix).unwrap_or_default().as_slice(), raw].concat()
}

/// The `-pkeyopt` arguments that select `scheme` in `pkeyutl`.
fn scheme_options(scheme: Scheme<'_>) -> Vec<String> {
    let (instance, context) = match scheme {
        Scheme::Pure => return Vec::new(),
        Scheme::Ctx(context) => ("Ed25519ctx", context),
        Scheme::Ph(context) => ("Ed25519ph", context),
    };
    let mut options = vec!["-pkeyopt".to_owned(), format!("instance:{instance}")];
    if !context.is_empty() {
        options.push("-pkeyopt".to_owned());
        options.push(format!("hexcontext-string:{}", to_hex(context)));
    }
    options
}

fn oracle_sign(
    oracle: &Oracle,
    seed: &[u8],
    scheme: Scheme<'_>,
    msg: &[u8],
    tag: &str,
) -> Option<Vec<u8>> {
    let key = write(&format!("{tag}-key.der"), &der(PKCS8_PREFIX, seed));
    let input = write(&format!("{tag}-msg"), msg);
    let mut args: Vec<String> = [
        "pkeyutl", "-sign", "-inkey", &key, "-keyform", "DER", "-rawin", "-in", &input,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    args.extend(scheme_options(scheme));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run(oracle, &args)
}

fn oracle_verifies(
    oracle: &Oracle,
    public: &[u8],
    scheme: Scheme<'_>,
    msg: &[u8],
    sig: &[u8],
    tag: &str,
) -> bool {
    let key = write(&format!("{tag}-pub.der"), &der(SPKI_PREFIX, public));
    let input = write(&format!("{tag}-msg"), msg);
    let sig_file = write(&format!("{tag}-sig"), sig);
    let mut args: Vec<String> = [
        "pkeyutl", "-verify", "-pubin", "-inkey", &key, "-keyform", "DER", "-rawin", "-in", &input,
        "-sigfile", &sig_file,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    args.extend(scheme_options(scheme));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run(oracle, &args).is_some()
}

/// A key pair the oracle generated: the seed and public key it wrote.
fn oracle_key(oracle: &Oracle, tag: &str) -> ([u8; KEY], [u8; KEY]) {
    let pkcs8 = run(
        oracle,
        &["genpkey", "-algorithm", "ED25519", "-outform", "DER"],
    )
    .unwrap_or_else(|| panic!("{}: genpkey failed", oracle.version));
    let key = write(&format!("{tag}-genpkey.der"), &pkcs8);
    let spki = run(
        oracle,
        &[
            "pkey", "-inform", "DER", "-in", &key, "-pubout", "-outform", "DER",
        ],
    )
    .unwrap_or_else(|| panic!("{}: pkey -pubout failed", oracle.version));
    let split = |der: &[u8], prefix: &str| -> [u8; KEY] {
        let (head, raw) = der.split_at(der.len() - KEY);
        assert_eq!(to_hex(head), prefix, "{}", oracle.version);
        raw.try_into().unwrap_or_else(|_| panic!("short DER"))
    };
    (split(&pkcs8, PKCS8_PREFIX), split(&spki, SPKI_PREFIX))
}

/// Deterministic test bytes (SplitMix64), so a failure reproduces.
fn test_message(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn test_bytes(seed: u64) -> [u8; KEY] {
    test_message(seed, KEY)
        .try_into()
        .unwrap_or_else(|_| panic!("length"))
}

#[test]
fn oracle_keys_give_the_same_public_key() {
    for oracle in oracles_or_skip("oracle_keys_give_the_same_public_key") {
        for i in 0..8 {
            let (seed, public) = oracle_key(&oracle, &format!("pub{i}"));
            let ours = SigningKey::from_seed(&seed).verifying_key();
            assert_eq!(ours.as_bytes(), &public, "{}", oracle.version);
        }
    }
}

/// Signatures are deterministic, so ours and the oracle's must be the same
/// bytes, under every scheme, for keys from either side.
#[test]
fn oracle_signatures_match_ours_byte_for_byte() {
    let long_context = test_message(99, 255);
    let schemes = [
        Scheme::Pure,
        Scheme::Ctx(b"oxi-ssl"),
        Scheme::Ctx(&long_context),
        Scheme::Ph(&[]),
        Scheme::Ph(b"oxi-ssl"),
    ];
    for oracle in oracles_or_skip("oracle_signatures_match_ours_byte_for_byte") {
        let empty_ok = reads_empty_input(&oracle, "oracle_signatures_match_ours_byte_for_byte");
        let (oracle_seed, _) = oracle_key(&oracle, "sig");
        for (i, seed) in [oracle_seed, test_bytes(10), test_bytes(11)]
            .iter()
            .enumerate()
        {
            let key = SigningKey::from_seed(seed);
            let public = key.verifying_key();
            for (j, &scheme) in schemes.iter().enumerate() {
                for (k, len) in [0, 1, 64, 1000].into_iter().enumerate() {
                    if len == 0 && !empty_ok {
                        continue;
                    }
                    let tag = format!("sig{i}-{j}-{k}");
                    let msg = test_message(len as u64, len);
                    let ours = sign(&key, scheme, &msg).unwrap_or_else(|err| panic!("{err}"));
                    let theirs = oracle_sign(&oracle, seed, scheme, &msg, &tag);
                    assert_eq!(
                        theirs.as_deref(),
                        Some(ours.as_slice()),
                        "{} {scheme:?} len {len}",
                        oracle.version
                    );
                    assert!(
                        oracle_verifies(&oracle, public.as_bytes(), scheme, &msg, &ours, &tag),
                        "{} {scheme:?} len {len}",
                        oracle.version
                    );
                    let theirs = theirs.unwrap_or_default();
                    assert!(
                        verifies(public.as_bytes(), scheme, &msg, &theirs),
                        "{} {scheme:?} len {len}",
                        oracle.version
                    );
                }
            }
        }
    }
}

/// OpenSSL refuses an Ed25519ctx context that is empty or longer than 255
/// bytes, as `sign_ctx` does.
#[test]
fn oracle_refuses_the_contexts_we_refuse() {
    let seed = test_bytes(12);
    let long = [7u8; 256];
    for oracle in oracles_or_skip("oracle_refuses_the_contexts_we_refuse") {
        for (scheme, tag) in [
            (Scheme::Ctx(&[]), "ctx-empty"),
            (Scheme::Ctx(&long), "ctx-long"),
            (Scheme::Ph(&long), "ph-long"),
        ] {
            let ours = sign(&SigningKey::from_seed(&seed), scheme, b"m");
            assert_eq!(ours, Err(Error::InvalidContext));
            let theirs = oracle_sign(&oracle, &seed, scheme, b"m", tag);
            assert_eq!(theirs, None, "{} {tag}", oracle.version);
        }
    }
}

/// A verification vector: a public key, message, and signature, for Ed25519
/// or, with `prehash`, for Ed25519ph with the empty context.
struct Case {
    name: String,
    public: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    prehash: bool,
}

fn case(name: String, record: &Record, keys: [&str; 3], prehash: bool) -> Case {
    let [public, msg, sig] = keys.map(|key| bytes(record, key));
    Case {
        name,
        public,
        msg,
        sig,
        prehash,
    }
}

/// Every verification vector in the suite, through `pkeyutl -verify`: the
/// oracle accepts exactly the ones we accept.
#[test]
fn oracle_agrees_on_every_vector() {
    let mut cases = Vec::new();
    for record in load("wycheproof/ed25519_test.kat") {
        let name = format!("wycheproof tcId {}", field(&record, "tcId"));
        cases.push(case(name, &record, ["publicKey.pk", "msg", "sig"], false));
    }
    for record in load("speccheck/cases.kat") {
        let name = format!("speccheck {}", field(&record, "case"));
        cases.push(case(name, &record, ["public", "msg", "sig"], false));
    }
    for record in crafted() {
        let name = format!("crafted {}", field(&record, "case"));
        cases.push(case(name, &record, ["public", "msg", "sig"], false));
    }
    for record in acvp("acvp/EDDSA-SigVer-1.0.kat") {
        let name = format!("acvp tcId {}", field(&record, "tcId"));
        let prehash = field(&record, "preHash") == "true";
        cases.push(case(name, &record, ["q", "message", "signature"], prehash));
    }
    assert_eq!(cases.len(), 210 + 12 + 26 + 10);
    for oracle in oracles_or_skip("oracle_agrees_on_every_vector") {
        let empty_ok = reads_empty_input(&oracle, "oracle_agrees_on_every_vector");
        for (i, case) in cases.iter().enumerate() {
            if case.msg.is_empty() && !empty_ok {
                continue;
            }
            let scheme = if case.prehash {
                Scheme::Ph(&[])
            } else {
                Scheme::Pure
            };
            let ours = verifies(&case.public, scheme, &case.msg, &case.sig);
            let tag = format!("v{i}");
            let theirs = oracle_verifies(&oracle, &case.public, scheme, &case.msg, &case.sig, &tag);
            assert_eq!(ours, theirs, "{} {}", oracle.version, case.name);
        }
    }
}
