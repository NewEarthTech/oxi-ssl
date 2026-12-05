//! Hostile CRL sets: revocation checking stays inside one verification's
//! work budget whatever CRLs it is handed, and says so with error 1 when
//! the budget runs out. Each case is timed and printed under
//! `--nocapture`.
//!
//! - many lists for one issuer, none of them revoking the target;
//! - a long run of delta CRLs for one complete CRL;
//! - an issuing distribution point and a cRLDistributionPoints of tens of
//!   thousands of names each, which compare pair by pair;
//! - a CRL of a million entries checked for every certificate of a path.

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

/// The most a hostile case may take on a loaded machine; the budget is
/// about a quarter of a second of work.
const BOUND: Duration = Duration::from_secs(5);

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
fn timed(
    label: &str,
    chain: &Chain,
    store: &TrustStore,
    options: &VerifyOptions,
) -> Result<(), VerifyErrorKind> {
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
    assert!(took < BOUND, "{label}: {took:?}");
    result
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

#[test]
fn many_lists_for_one_issuer() {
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
    let result = timed(
        "20000 lists from the leaf's issuer",
        &chain,
        &store,
        &options(CrlCheck::Target),
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn a_long_run_of_delta_crls() {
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
    let result = timed("10000 delta CRLs, none applying", &chain, &store, &options);
    assert_eq!(result, Ok(()));
}

#[test]
fn huge_distribution_points_stay_in_the_budget() {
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
    let result = timed(
        "30000 x 30000 distribution point names",
        &chain,
        &store,
        &options(CrlCheck::Target),
    );
    assert_eq!(result, Err(VerifyErrorKind::WorkLimitExceeded));
}

#[test]
fn a_million_entries_for_every_certificate() {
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
    let result = timed(
        "a million entries, -crl_check_all",
        &chain,
        &store,
        &options(CrlCheck::All),
    );
    assert_eq!(result, Ok(()));
}
