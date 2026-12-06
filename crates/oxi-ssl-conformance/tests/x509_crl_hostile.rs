//! Hostile CRL sets: revocation checking stays inside one verification's
//! work budget whatever CRLs it is handed, and says so with error 1 when
//! the budget runs out. Each case asserts its verdict, and is timed and
//! printed under `--nocapture`; `every_set_finishes_within_seconds`, which
//! runs only when asked (`--ignored`), holds each to an absolute bound.
//!
//! - many lists for one issuer, none of them revoking the target;
//! - a long run of delta CRLs for one complete CRL;
//! - an issuing distribution point and a cRLDistributionPoints of tens of
//!   thousands of names each, which compare pair by pair;
//! - a CRL of a million entries checked for every certificate of a path;
//! - indirect CRLs whose entries carry certificateIssuer lists of up to
//!   ten thousand names, whose issuers the store works out once;
//! - such a CRL under the wrong key, reported under every continuation.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use oxi_ssl::asn1::DateTime;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder,
    CertificateRevocationList, CrlBuilder, CrlCheck, CrlDistributionPoints, CrlNumber, CrlScope,
    DeltaCrlIndicator, DistributionPoint, DistributionPointName, Extension, FreshestCrl,
    GeneralName, IssuingDistributionPoint, Name, RevokedCertificate, TrustStore, VerifyErrorKind,
    VerifyOptions, verify,
};
use oxi_ssl::x509::{CertificateIssuer, Continuation, VerifyEvent, verify_report};

/// The most a hostile case may take on a loaded machine; the budget is
/// about a quarter of a second of work.
const BOUND: Duration = Duration::from_secs(5);

/// A case's verdict and how long its verification took.
type Timed = (Result<(), VerifyErrorKind>, Duration);

fn name(text: &str) -> Name {
    Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
}

fn date(year: u16, month: u8, day: u8) -> DateTime {
    DateTime::new(year, month, day, 0, 0, 0).expect("date")
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(SigningKey::from_seed(&[seed; 32]))
}

fn algorithm(key: &PrivateKey) -> Algorithm {
    Algorithm::for_key(key.algorithm(), None).expect("Ed25519")
}

struct Chain {
    root: Certificate,
    int: Certificate,
    leaf: Certificate,
    int_key: PrivateKey,
}

/// root -> int -> leaf, the leaf with `leaf_extensions`.
fn chain(leaf_extensions: Vec<Extension>) -> Chain {
    let (root_key, int_key, leaf_key) = (key(1), key(2), key(3));
    let validity = oxi_ssl::x509::Validity::new(date(2026, 1, 1), date(2036, 1, 1));
    let ca = Extension::from_value(
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    );
    let root = CertificateBuilder::new(
        1.into(),
        name("root"),
        validity,
        name("root"),
        &root_key.public_key(),
    )
    .extension(ca.clone())
    .sign_deterministic(&root_key, algorithm(&root_key))
    .expect("root");
    let int = CertificateBuilder::new(
        2.into(),
        name("root"),
        validity,
        name("int"),
        &int_key.public_key(),
    )
    .extension(ca)
    .sign_deterministic(&root_key, algorithm(&root_key))
    .expect("int");
    let mut leaf = CertificateBuilder::new(
        4.into(),
        name("int"),
        validity,
        name("leaf"),
        &leaf_key.public_key(),
    );
    for extension in leaf_extensions {
        leaf = leaf.extension(extension);
    }
    let leaf = leaf
        .sign_deterministic(&int_key, algorithm(&int_key))
        .expect("leaf");
    Chain {
        root,
        int,
        leaf,
        int_key,
    }
}

fn options(check: CrlCheck) -> VerifyOptions {
    let mut options = VerifyOptions::new(date(2026, 6, 1));
    options.crl_check = check;
    options
}

/// Runs `verify` and prints the time and the verdict.
fn timed(label: &str, chain: &Chain, store: &TrustStore, options: &VerifyOptions) -> Timed {
    let start = Instant::now();
    let result = verify(
        &chain.leaf,
        std::slice::from_ref(&chain.int),
        store,
        options,
    )
    .map(|_| ())
    .map_err(|err| err.kind());
    let took = start.elapsed();
    eprintln!(
        "{label}: {result:?} in {:.1} ms",
        took.as_secs_f64() * 1000.0
    );
    (result, took)
}

fn store_with(
    chain: &Chain,
    crls: impl IntoIterator<Item = CertificateRevocationList>,
) -> TrustStore {
    let mut store = TrustStore::new();
    for crl in crls {
        store.add_crl(crl);
    }
    store.add(chain.root.clone());
    store
}

fn many_lists() -> Timed {
    let chain = chain(Vec::new());
    let start = Instant::now();
    let crls: Vec<CertificateRevocationList> = (0..20_000u32)
        .map(|n| {
            let day = u8::try_from(n % 28).expect("day") + 1;
            CrlBuilder::new(name("int"), date(2026, 1, day))
                .next_update(date(2036, 1, 1))
                .revoke(RevokedCertificate::new(
                    u64::from(n + 100).into(),
                    date(2026, 1, 1),
                ))
                .extension(Extension::from_value(false, &CrlNumber::from(u64::from(n))))
                .sign_deterministic(&chain.int_key, algorithm(&chain.int_key))
                .expect("crl")
        })
        .collect();
    eprintln!("built 20000 CRLs in {:.1} s", start.elapsed().as_secs_f64());
    let start = Instant::now();
    let store = store_with(&chain, crls);
    eprintln!(
        "stored them in {:.1} ms",
        start.elapsed().as_secs_f64() * 1000.0
    );
    timed(
        "20000 lists from the leaf's issuer",
        &chain,
        &store,
        &options(CrlCheck::Target),
    )
}

#[test]
fn many_lists_for_one_issuer() {
    assert_eq!(many_lists().0, Ok(()));
}

fn long_run_of_deltas() -> Timed {
    let fresh = Extension::from_value(
        false,
        &FreshestCrl(vec![DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(vec![GeneralName::Uri(
                "http://crl.example/delta".into(),
            )])),
            reasons: None,
            crl_issuer: None,
        }]),
    );
    let chain = chain(vec![fresh]);
    let sign = |builder: CrlBuilder| {
        builder
            .sign_deterministic(&chain.int_key, algorithm(&chain.int_key))
            .expect("crl")
    };
    let base = sign(
        CrlBuilder::new(name("int"), date(2026, 1, 1))
            .next_update(date(2036, 1, 1))
            .extension(Extension::from_value(false, &CrlNumber::from(1_000_000))),
    );
    // Deltas whose base number is above the complete CRL's: none applies,
    // and every one is looked at.
    let deltas: Vec<CertificateRevocationList> = (0..10_000u64)
        .map(|n| {
            sign(
                CrlBuilder::new(name("int"), date(2026, 2, 1))
                    .next_update(date(2036, 1, 1))
                    .revoke(RevokedCertificate::new(4.into(), date(2026, 1, 1)))
                    .extension(Extension::from_value(
                        false,
                        &CrlNumber::from(2_000_000 + n),
                    ))
                    .extension(Extension::from_value(
                        true,
                        &DeltaCrlIndicator(CrlNumber::from(1_500_000 + n)),
                    )),
            )
        })
        .collect();
    let store = store_with(&chain, std::iter::once(base).chain(deltas));
    let mut options = options(CrlCheck::Target);
    options.use_deltas = true;
    timed("10000 delta CRLs, none applying", &chain, &store, &options)
}

#[test]
fn a_long_run_of_delta_crls() {
    assert_eq!(long_run_of_deltas().0, Ok(()));
}

fn huge_distribution_points() -> Timed {
    let uris = |prefix: &str, count: usize| -> Vec<GeneralName> {
        (0..count)
            .map(|n| GeneralName::Uri(format!("http://{prefix}{n}.example/crl")))
            .collect()
    };
    let points = Extension::from_value(
        false,
        &CrlDistributionPoints(vec![DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(uris("leaf", 30_000))),
            reasons: None,
            crl_issuer: None,
        }]),
    );
    let chain = chain(vec![points]);
    let crl = CrlBuilder::new(name("int"), date(2026, 1, 1))
        .next_update(date(2036, 1, 1))
        .extension(Extension::from_value(
            true,
            &IssuingDistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(uris("crl", 30_000))),
                scope: CrlScope::All,
                only_some_reasons: None,
                indirect_crl: false,
            },
        ))
        .sign_deterministic(&chain.int_key, algorithm(&chain.int_key))
        .expect("crl");
    eprintln!(
        "CRL of {} bytes, leaf of {} bytes",
        crl.to_der().len(),
        chain.leaf.to_der().len()
    );
    let store = store_with(&chain, [crl]);
    timed(
        "30000 x 30000 distribution point names",
        &chain,
        &store,
        &options(CrlCheck::Target),
    )
}

#[test]
fn huge_distribution_points_stay_in_the_budget() {
    assert_eq!(
        huge_distribution_points().0,
        Err(VerifyErrorKind::WorkLimitExceeded)
    );
}

fn million_entries() -> Timed {
    let chain = chain(Vec::new());
    let mut builder = CrlBuilder::new(name("int"), date(2026, 1, 1)).next_update(date(2036, 1, 1));
    for serial in 100..1_000_100u64 {
        builder = builder.revoke(RevokedCertificate::new(serial.into(), date(2026, 1, 1)));
    }
    let crl = builder
        .sign_deterministic(&chain.int_key, algorithm(&chain.int_key))
        .expect("crl");
    let root_key = key(1);
    let root_crl = CrlBuilder::new(name("root"), date(2026, 1, 1))
        .next_update(date(2036, 1, 1))
        .sign_deterministic(&root_key, algorithm(&root_key))
        .expect("root crl");
    let store = store_with(&chain, [crl, root_crl]);
    timed(
        "a million entries, -crl_check_all",
        &chain,
        &store,
        &options(CrlCheck::All),
    )
}

#[test]
fn a_million_entries_for_every_certificate() {
    assert_eq!(million_entries().0, Ok(()));
}

/// The leaf of [`chain`] with a distribution point served by an indirect
/// CRL from `int`, and options that read indirect CRLs.
fn indirect_chain() -> (Chain, VerifyOptions) {
    let points = Extension::from_value(
        false,
        &CrlDistributionPoints(vec![DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(vec![GeneralName::Uri(
                "http://crl.example/x".into(),
            )])),
            reasons: None,
            crl_issuer: Some(vec![GeneralName::DirectoryName(name("int"))]),
        }]),
    );
    let mut options = options(CrlCheck::Target);
    options.extended_crl = true;
    (chain(vec![points]), options)
}

/// An indirect CRL from `int` with `entries` entries, none for the leaf,
/// each with a certificateIssuer of `depth` other names, signed by `key`.
fn deep_crl(entries: u64, depth: usize, key: &PrivateKey) -> CertificateRevocationList {
    let names = (0..depth)
        .map(|n| GeneralName::DirectoryName(name(&format!("other issuer {n:06}"))))
        .collect();
    let issuer = Extension::from_value(true, &CertificateIssuer(names));
    let mut builder = CrlBuilder::new(name("int"), date(2026, 1, 1))
        .next_update(date(2036, 1, 1))
        .extension(Extension::from_value(
            true,
            &IssuingDistributionPoint {
                distribution_point: None,
                scope: CrlScope::All,
                only_some_reasons: None,
                indirect_crl: true,
            },
        ));
    for serial in 0..entries {
        builder = builder.revoke(
            RevokedCertificate::new((1000 + serial).into(), date(2026, 3, 1))
                .with_extensions(vec![issuer.clone()])
                .expect("entry"),
        );
    }
    builder
        .sign_deterministic(key, algorithm(key))
        .expect("crl")
}

fn deep_issuers() -> Vec<Timed> {
    let (chain, options) = indirect_chain();
    [(100_000, 1), (10, 10_000)]
        .into_iter()
        .map(|(entries, depth)| {
            let crl = deep_crl(entries, depth, &chain.int_key);
            let size = crl.to_der().len();
            let start = Instant::now();
            let store = store_with(&chain, [crl]);
            eprintln!(
                "{entries} x {depth} names ({size} bytes) stored in {:.1} ms",
                start.elapsed().as_secs_f64() * 1000.0
            );
            timed(
                &format!("indirect CRL, {entries} entries x {depth} names"),
                &chain,
                &store,
                &options,
            )
        })
        .collect()
}

#[test]
fn deep_certificate_issuer_lists() {
    for (result, _) in deep_issuers() {
        assert_eq!(result, Ok(()));
    }
}

/// The deep indirect CRL under the wrong key: its signature fails (8)
/// under every continuation, and under [`Continuation::Always`] the lookup
/// that follows compares serial numbers only, so it costs no more.
fn forged_deep() -> Vec<Timed> {
    let (chain, options) = indirect_chain();
    let store = store_with(&chain, [deep_crl(10, 10_000, &key(9))]);
    [
        Continuation::Stop,
        Continuation::Verify,
        Continuation::Always,
    ]
    .into_iter()
    .map(|continuation| {
        let start = Instant::now();
        let report = verify_report(
            &chain.leaf,
            std::slice::from_ref(&chain.int),
            &store,
            &options,
            continuation,
        );
        let took = start.elapsed();
        let codes: Vec<u32> = report
            .events()
            .iter()
            .filter_map(|event| match event {
                VerifyEvent::Failed(error) => Some(error.code()),
                VerifyEvent::Passed(_) => None,
            })
            .collect();
        eprintln!(
            "forged 10 x 10000 names, {continuation:?}: {codes:?} in {:.1} ms",
            took.as_secs_f64() * 1000.0
        );
        let result = if codes == [8] {
            Err(VerifyErrorKind::CrlSignatureFailure)
        } else {
            Ok(())
        };
        (result, took)
    })
    .collect()
}

#[test]
fn a_forged_deep_crl_fails_its_signature_under_every_continuation() {
    for (result, _) in forged_deep() {
        assert_eq!(result, Err(VerifyErrorKind::CrlSignatureFailure));
    }
}

/// Each hostile set's verification within [`BOUND`]: a wall-clock bound,
/// so it runs only when asked.
#[test]
#[ignore = "an absolute time bound; run with --ignored on a quiet machine"]
fn every_set_finishes_within_seconds() {
    let mut timings = vec![
        many_lists(),
        long_run_of_deltas(),
        huge_distribution_points(),
        million_entries(),
    ];
    timings.extend(deep_issuers());
    timings.extend(forged_deep());
    for (index, (_, took)) in timings.iter().enumerate() {
        assert!(*took < BOUND, "set {index}: {took:?}");
    }
}
