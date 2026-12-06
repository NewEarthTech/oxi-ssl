//! Path building on ambiguous and hostile pools: which issuer is tried
//! first, loops through cross-certificates, large pools, and the slow
//! chains of the X.509 part 2 review, each with a time bound.
//!
//! - Trusted first: twenty untrusted certificates carry the root's name and
//!   key but a signature the root never made, so each one leads to a path
//!   that fails; the root in the store must be tried before them, or the
//!   sixteen complete paths the search validates run out first.
//! - Signature first: twenty intermediates with the right name, issued by
//!   the root, hold another key than the one that signed the leaf; the one
//!   whose key verifies the leaf must be tried first for the same reason.
//! - A tangle of six CAs, each issued by every other, with the link to the
//!   root last: a path never holds the same subject and key twice, so the
//!   search reaches the honest link before its limits.
//! - Thirty thousand distinct intermediates: the pool is deduplicated in
//!   O(n log n), so four times the pool takes well under eight times as
//!   long, the fastest of interleaved rounds compared; the absolute bound
//!   [`LARGE_POOL_BOUND`] is an ignored test, for an idle machine.
//! - The review's two slow chains, `hostile/deep-rsa` (RSA-3072 keys with
//!   a 3071-bit public exponent, 22 s before this round) and
//!   `hostile/deep-nc` (100 excluded subtrees and 99 names in each of 100
//!   intermediates, 58 s), each under [`HOSTILE_BOUND`].

#![forbid(unsafe_code)]

use std::fs;
use std::time::{Duration, Instant};

use oxi_ssl::asn1::DateTime;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder, Extension, Name,
    TrustStore, Validity, VerifiedPath, VerifyError, VerifyErrorKind, VerifyOptions,
    date_time_from_unix, verify,
};
use oxi_ssl_conformance::kat::vectors_dir;

/// The longest either hostile chain may take, in a debug build at a load
/// average of 20; a release build takes under 10 ms.
const HOSTILE_BOUND: Duration = Duration::from_secs(2);

/// The longest verifying against the large pool may take, in a debug
/// build at a load average of 20 (an ignored test: at 61 it took 1.8 s).
const LARGE_POOL_BOUND: Duration = Duration::from_secs(1);

fn options() -> VerifyOptions {
    VerifyOptions::new(date_time_from_unix(1_780_272_000).expect("time"))
}

fn name(text: &str) -> Name {
    Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(SigningKey::from_seed(&[seed; 32]))
}

/// A certificate for `subject` holding `subject_key`'s public key, issued
/// under `issuer`'s name and signed with `signer`.
fn issue(
    serial: u64,
    issuer: &Name,
    signer: &PrivateKey,
    subject: &Name,
    subject_key: &PrivateKey,
    ca: bool,
) -> Certificate {
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let algorithm = Algorithm::for_key(signer.algorithm(), None).expect("Ed25519");
    let mut builder = CertificateBuilder::new(
        serial.into(),
        issuer.clone(),
        validity,
        subject.clone(),
        &subject_key.public_key(),
    );
    if ca {
        builder = builder.extension(Extension::from_value(
            true,
            &BasicConstraints {
                ca: true,
                path_len_constraint: None,
            },
        ));
    }
    builder.sign_deterministic(signer, algorithm).expect("sign")
}

fn store(certificates: &[&Certificate]) -> TrustStore {
    let mut store = TrustStore::new();
    for certificate in certificates {
        store.add((*certificate).clone());
    }
    store
}

#[test]
fn trusted_issuers_are_tried_first() {
    let (root_name, other_name) = (name("root"), name("other root"));
    let (root_key, other_key, wrong_key) = (key(1), key(2), key(3));
    let root = issue(1, &root_name, &root_key, &root_name, &root_key, true);
    let other = issue(2, &other_name, &other_key, &other_name, &other_key, true);
    let leaf = issue(3, &root_name, &root_key, &name("leaf"), &key(4), false);
    let decoys: Vec<Certificate> = (10..30)
        .map(|serial| issue(serial, &other_name, &wrong_key, &root_name, &root_key, true))
        .collect();
    let trust = store(&[&root, &other]);
    let path = verify(&leaf, &decoys, &trust, &options()).expect("the root is tried first");
    assert_eq!(path.anchor(), Some(&root));
    // The decoys alone fail on the root's missing signature.
    let alone = store(&[&other]);
    let error = verify(&leaf, &decoys, &alone, &options()).expect_err("decoys");
    assert_eq!(
        (error.kind(), error.depth()),
        (VerifyErrorKind::CertSignatureFailure, 1)
    );
}

#[test]
fn issuers_whose_key_verifies_are_tried_first() {
    let (root_name, int_name) = (name("root"), name("intermediate"));
    let (root_key, int_key, decoy_key) = (key(1), key(5), key(6));
    let root = issue(1, &root_name, &root_key, &root_name, &root_key, true);
    let intermediate = issue(2, &root_name, &root_key, &int_name, &int_key, true);
    let leaf = issue(3, &int_name, &int_key, &name("leaf"), &key(4), false);
    let mut pool: Vec<Certificate> = (10..30)
        .map(|serial| issue(serial, &root_name, &root_key, &int_name, &decoy_key, true))
        .collect();
    pool.push(intermediate.clone());
    let path = verify(&leaf, &pool, &store(&[&root]), &options()).expect("verifies");
    assert_eq!(path.certificates().get(1), Some(&intermediate));
    // Without the real intermediate every path fails on the leaf.
    pool.pop();
    let error = verify(&leaf, &pool, &store(&[&root]), &options()).expect_err("decoys");
    assert_eq!(
        (error.kind(), error.depth()),
        (VerifyErrorKind::CertSignatureFailure, 0)
    );
}

/// A certificate that looks self-signed ends a path (openssl-verification-
/// options(1): chain construction stops there) even when the trusted root
/// of its name really signed it; both oracles give 7 at 0 on this shape.
#[test]
fn an_untrusted_apparently_self_signed_certificate_ends_the_path() {
    let root_name = name("root");
    let (store_key, pool_key) = (key(1), key(2));
    let store_root = issue(1, &root_name, &store_key, &root_name, &store_key, true);
    let look_alike = issue(2, &root_name, &store_key, &root_name, &pool_key, true);
    let leaf = issue(3, &root_name, &pool_key, &name("leaf"), &key(4), false);
    let error = verify(&leaf, &[look_alike], &store(&[&store_root]), &options())
        .expect_err("the look-alike ends the path");
    assert_eq!(
        (error.kind(), error.depth()),
        (VerifyErrorKind::CertSignatureFailure, 0)
    );
}

#[test]
fn a_tangle_with_the_honest_link_last_verifies() {
    const CAS: u8 = 6;
    let root_name = name("root");
    let root_key = key(100);
    let root = issue(1, &root_name, &root_key, &root_name, &root_key, true);
    let keys: Vec<PrivateKey> = (0..CAS).map(|i| key(110 + i)).collect();
    let names: Vec<Name> = (0..CAS).map(|i| name(&format!("tangle {i}"))).collect();
    let mut pool = Vec::new();
    let mut serial = 10;
    for (subject, subject_key) in keys.iter().enumerate() {
        for (issuer, issuer_key) in keys.iter().enumerate() {
            if subject != issuer {
                serial += 1;
                pool.push(issue(
                    serial,
                    &names[issuer],
                    issuer_key,
                    &names[subject],
                    subject_key,
                    true,
                ));
            }
        }
    }
    pool.push(issue(2, &root_name, &root_key, &names[0], &keys[0], true));
    let last = usize::from(CAS - 1);
    let leaf = issue(3, &names[last], &keys[last], &name("leaf"), &key(99), false);
    let start = Instant::now();
    let result = verify(&leaf, &pool, &store(&[&root]), &options());
    eprintln!(
        "a tangle of {} certificates, the honest link last: {:?} in {:?}",
        pool.len(),
        result.as_ref().map(|path| path.certificates().len()),
        start.elapsed()
    );
    assert!(result.is_ok(), "{result:?}");
}

/// The leaf, a store holding its root, and for each of `sizes` a pool of
/// that many distinct certificates and the leaf's issuer. The decoys are
/// made without signing each: the serial number is the only field that
/// changes, and their signatures no longer verify.
fn large_pools<const N: usize>(
    sizes: [u32; N],
) -> (Certificate, TrustStore, [Vec<Certificate>; N]) {
    let (root_name, int_name) = (name("root"), name("intermediate"));
    let (root_key, int_key) = (key(1), key(5));
    let root = issue(1, &root_name, &root_key, &root_name, &root_key, true);
    let intermediate = issue(2, &root_name, &root_key, &int_name, &int_key, true);
    let leaf = issue(3, &int_name, &int_key, &name("leaf"), &key(4), false);
    let template = issue(0x0100_0000, &name("x"), &key(7), &name("y"), &key(8), true);
    let der = template.to_der();
    let at = der
        .windows(4)
        .position(|window| window == [0x02, 0x04, 0x01, 0x00])
        .expect("serial");
    let pools = sizes.map(|size| {
        let mut pool: Vec<Certificate> = (0..size)
            .map(|index| {
                let mut copy = der.to_vec();
                let [_, a, b, c] = index.to_be_bytes();
                copy[at + 3..at + 6].copy_from_slice(&[a, b, c]);
                Certificate::from_der(&copy).expect("reads")
            })
            .collect();
        pool.push(intermediate.clone());
        pool
    });
    (leaf, store(&[&root]), pools)
}

#[test]
fn a_large_pool_is_deduplicated_in_near_linear_time() {
    // Timed in seven interleaved rounds, the fastest of each size compared,
    // so load on the machine falls on both sizes alike.
    let (leaf, trust, pools) = large_pools([7_500, 30_000]);
    let mut best = [f64::MAX; 2];
    for _ in 0..7 {
        for (best, pool) in best.iter_mut().zip(&pools) {
            let start = Instant::now();
            let result = verify(&leaf, pool, &trust, &options());
            *best = best.min(start.elapsed().as_secs_f64());
            assert!(result.is_ok(), "{result:?}");
        }
    }
    let [small, big] = best;
    eprintln!("pools of 7,501 and 30,001 certificates: {small:.3} s and {big:.3} s (fastest of 7)");
    // Four times the pool: O(n log n) work takes a little over four times
    // as long; comparing each certificate with those before it takes
    // sixteen.
    assert!(big < small * 8.0 + 0.05, "{small:.3} s -> {big:.3} s");
}

#[test]
#[ignore = "an absolute time bound, for an idle machine: run with --ignored"]
fn a_large_pool_verifies_within_its_bound() {
    let (leaf, trust, [pool]) = large_pools([30_000]);
    let start = Instant::now();
    let result = verify(&leaf, &pool, &trust, &options());
    let elapsed = start.elapsed();
    eprintln!("a pool of {} certificates: {elapsed:?}", pool.len());
    assert!(result.is_ok(), "{result:?}");
    assert!(elapsed < LARGE_POOL_BOUND, "{elapsed:?}");
}

/// Verifies one `hostile/` fixture case as its folder holds it.
fn hostile(case: &str) -> (Result<VerifiedPath, VerifyError>, Duration) {
    let dir = vectors_dir()
        .join("oracle/4.1.1/x509-path/hostile")
        .join(case);
    let read = |file: &str| {
        let text = fs::read(dir.join(file)).unwrap_or_else(|err| panic!("{case}/{file}: {err}"));
        Certificate::from_pem_all(&text).unwrap_or_else(|err| panic!("{case}/{file}: {err}"))
    };
    let mut trust = TrustStore::new();
    for certificate in read("trusted.pem") {
        trust.add(certificate);
    }
    let pool = read("untrusted.pem");
    let leaf = read("leaf.pem").into_iter().next().expect("leaf");
    let start = Instant::now();
    let result = verify(&leaf, &pool, &trust, &options());
    (result, start.elapsed())
}

#[test]
fn the_reviews_slow_chains_finish_within_the_bound() {
    for case in ["deep-rsa", "deep-nc"] {
        let (result, elapsed) = hostile(case);
        eprintln!("hostile/{case}: {result:?} in {elapsed:?}");
        let error = result.expect_err(case);
        assert_eq!(
            (error.kind(), error.depth()),
            (VerifyErrorKind::CertSignatureFailure, 100),
            "{case}"
        );
        assert!(elapsed < HOSTILE_BOUND, "{case}: {elapsed:?}");
    }
}
