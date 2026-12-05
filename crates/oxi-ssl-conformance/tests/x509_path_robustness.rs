//! Path building and validation on damaged and hostile input: no panic, and
//! bounded work.
//!
//! - Every truncation of each certificate of the fixture chains
//!   (`vectors/oracle/4.1.1/x509-path/chain/` and `path/`), and the PEM text
//!   of each trust store and pool cut at every line: whatever still reads
//!   goes through `verify`.
//! - A few thousand random changes of one to three bytes in the chain
//!   certificates, each certificate that still reads put back in its place.
//! - Random orders of one pool holding every intermediate of the fixture
//!   chains and the cross-signing cases: each chain's leaf still verifies,
//!   whatever the order.
//! - A hostile pool: CAs each cross-signed by every other, so the number of
//!   paths grows factorially; the search stops at its limits.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use oxi_ssl::asn1::DateTime;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder, Extension, Name,
    TrustStore, Validity, VerifyErrorKind, VerifyOptions, date_time_from_unix, verify,
};
use oxi_ssl_conformance::kat::vectors_dir;

const SEED: u64 = 0x7061_7468_6275_696c;
const CHANGES: usize = 3000;
const SHUFFLES: usize = 200;

/// The slowest one verification may be, a generous bound at load 30 for
/// chains whose slowest signature is SLH-DSA.
const SLOWEST: Duration = Duration::from_secs(2);

/// xorshift64*, for reproducible choices.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).expect("bound")).expect("index")
    }
}

/// One fixture case: its trust store text, pool, and leaf.
struct Chain {
    name: String,
    trusted: Vec<Certificate>,
    untrusted: Vec<Certificate>,
    leaf: Certificate,
}

fn read(path: &Path) -> Vec<Certificate> {
    if !path.exists() {
        return Vec::new();
    }
    let text = fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    Certificate::from_pem_all(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn chains() -> Vec<Chain> {
    let root = vectors_dir().join("oracle/4.1.1/x509-path");
    let mut chains = Vec::new();
    for group in ["chain", "path"] {
        let mut dirs: Vec<PathBuf> = fs::read_dir(root.join(group))
            .expect("fixtures")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.join("trusted.pem").exists())
            .collect();
        dirs.sort();
        for dir in dirs {
            let leaf = read(&dir.join("leaf.pem"))
                .into_iter()
                .next()
                .expect("leaf");
            chains.push(Chain {
                name: format!(
                    "{group}/{}",
                    dir.file_name().expect("name").to_string_lossy()
                ),
                trusted: read(&dir.join("trusted.pem")),
                untrusted: read(&dir.join("untrusted.pem")),
                leaf,
            });
        }
    }
    chains
}

fn options() -> VerifyOptions {
    VerifyOptions::new(date_time_from_unix(1_780_272_000).expect("time"))
}

fn store(certificates: &[Certificate]) -> TrustStore {
    let mut store = TrustStore::new();
    for certificate in certificates {
        store.add(certificate.clone());
    }
    store
}

/// Runs one verification and checks it took less than [`SLOWEST`].
fn timed_verify(
    label: &str,
    leaf: &Certificate,
    pool: &[Certificate],
    store: &TrustStore,
) -> Result<(), VerifyErrorKind> {
    let start = Instant::now();
    let result = verify(leaf, pool, store, &options())
        .map(|_| ())
        .map_err(|err| err.kind());
    let elapsed = start.elapsed();
    assert!(elapsed < SLOWEST, "{label}: {elapsed:?}");
    result
}

#[test]
fn truncated_certificates_and_stores_do_not_panic() {
    let chains = chains();
    let mut verified = 0usize;
    let mut tried = 0usize;
    for chain in &chains {
        let trust = store(&chain.trusted);
        let mut members: Vec<(usize, Certificate)> = Vec::new();
        members.push((0, chain.leaf.clone()));
        members.extend(chain.untrusted.iter().cloned().map(|c| (1, c)));
        members.extend(chain.trusted.iter().cloned().map(|c| (2, c)));
        for (role, certificate) in &members {
            let der = certificate.to_der();
            for length in 0..der.len() {
                tried += 1;
                let Ok(cut) = Certificate::from_der(&der[..length]) else {
                    continue;
                };
                verified += 1;
                let label = format!("{} role {role} cut at {length}", chain.name);
                let _ = timed_verify(&label, &cut, &chain.untrusted, &trust);
            }
        }
        for text in [&chain.trusted, &chain.untrusted] {
            let pem: String = text.iter().map(Certificate::to_pem).collect();
            let line_ends = pem.match_indices('\n').map(|(at, _)| at + 1);
            for length in core::iter::once(0).chain(line_ends) {
                tried += 1;
                let mut cut = TrustStore::new();
                if cut.add_pem(&pem.as_bytes()[..length]).is_ok() {
                    verified += 1;
                    let _ = timed_verify(&chain.name, &chain.leaf, &chain.untrusted, &cut);
                }
            }
        }
    }
    eprintln!(
        "{} chains: {tried} truncations, {verified} still read and went through verify",
        chains.len()
    );
    assert!(tried > 10_000);
}

#[test]
fn random_changes_do_not_panic() {
    let chains = chains();
    let mut rng = Rng(SEED);
    let mut read_back = 0usize;
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    for _ in 0..CHANGES {
        let chain = &chains[rng.below(chains.len())];
        let mut members: Vec<Certificate> = vec![chain.leaf.clone()];
        members.extend(chain.untrusted.iter().cloned());
        members.extend(chain.trusted.iter().cloned());
        let target = rng.below(members.len());
        let mut der = members[target].to_der().to_vec();
        for _ in 0..=rng.below(3) {
            let at = rng.below(der.len());
            der[at] = u8::try_from(rng.next() & 0xff).expect("byte");
        }
        let Ok(changed) = Certificate::from_der(&der) else {
            continue;
        };
        read_back += 1;
        members[target] = changed;
        let leaf = &members[0];
        let pool = &members[1..=chain.untrusted.len()];
        let trust = store(&members[1 + chain.untrusted.len()..]);
        let outcome = match timed_verify(&chain.name, leaf, pool, &trust) {
            Ok(()) => "OK".to_string(),
            Err(kind) => format!("{kind:?}"),
        };
        *outcomes.entry(outcome).or_default() += 1;
    }
    eprintln!("{CHANGES} random changes, {read_back} still read; verdicts {outcomes:?}");
    assert!(read_back > CHANGES / 10);
}

#[test]
fn shuffled_pools_find_the_same_paths() {
    let chains: Vec<Chain> = chains()
        .into_iter()
        .filter(|chain| chain.name.starts_with("chain/") && chain.name != "chain/rsa")
        .collect();
    let everything: Vec<Chain> = self::chains()
        .into_iter()
        .filter(|chain| chain.name != "chain/rsa")
        .collect();
    let mut pool: Vec<Certificate> = everything
        .iter()
        .flat_map(|chain| chain.untrusted.iter().cloned())
        .collect();
    let anchors: Vec<Certificate> = chains
        .iter()
        .flat_map(|chain| chain.trusted.iter().cloned())
        .collect();
    let trust = store(&anchors);
    let mut rng = Rng(SEED ^ 1);
    let mut runs = 0;
    for _ in 0..SHUFFLES {
        for index in (1..pool.len()).rev() {
            pool.swap(index, rng.below(index + 1));
        }
        let chain = &chains[rng.below(chains.len())];
        let result = timed_verify(&chain.name, &chain.leaf, &pool, &trust);
        assert_eq!(result, Ok(()), "{}", chain.name);
        runs += 1;
    }
    eprintln!(
        "{runs} shuffles of a {}-certificate pool, every leaf verified",
        pool.len()
    );
}

fn ca_name(text: &str) -> Name {
    Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
}

/// Twelve CAs, each issued by every other, and a leaf issued by the first:
/// the simple paths through the pool number in the hundreds of millions,
/// and none reaches the store, so the expansion limit ends the search
/// before the budget runs out: error 20, not 1.
#[test]
fn a_cross_signed_tangle_stops_at_the_search_limits() {
    const CAS: u8 = 12;
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let keys: Vec<PrivateKey> = (0..CAS)
        .map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])))
        .collect();
    let algorithm = Algorithm::for_key(keys[0].algorithm(), None).expect("Ed25519");
    let names: Vec<Name> = (0..CAS).map(|i| ca_name(&format!("tangle {i}"))).collect();
    let ca = Extension::from_value(
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    );
    let mut pool = Vec::new();
    for (subject, subject_key) in keys.iter().enumerate() {
        for (issuer, issuer_key) in keys.iter().enumerate() {
            if subject == issuer {
                continue;
            }
            let serial = u64::try_from(subject * 100 + issuer + 1).expect("serial");
            pool.push(
                CertificateBuilder::new(
                    serial.into(),
                    names[issuer].clone(),
                    validity,
                    names[subject].clone(),
                    &subject_key.public_key(),
                )
                .extension(ca.clone())
                .sign_deterministic(issuer_key, algorithm)
                .expect("sign"),
            );
        }
    }
    let leaf_key = PrivateKey::from(SigningKey::from_seed(&[200; 32]));
    let leaf = CertificateBuilder::new(
        1.into(),
        names[0].clone(),
        validity,
        ca_name("leaf"),
        &leaf_key.public_key(),
    )
    .sign_deterministic(&keys[0], algorithm)
    .expect("leaf");
    let unrelated_key = PrivateKey::from(SigningKey::from_seed(&[201; 32]));
    let unrelated = CertificateBuilder::new(
        1.into(),
        ca_name("unrelated"),
        validity,
        ca_name("unrelated"),
        &unrelated_key.public_key(),
    )
    .extension(ca)
    .sign_deterministic(&unrelated_key, algorithm)
    .expect("root");
    let trust = store(&[unrelated]);
    let start = Instant::now();
    let result = timed_verify("tangle", &leaf, &pool, &trust);
    let elapsed = start.elapsed();
    eprintln!(
        "a tangle of {} cross-signed CAs: {result:?} in {elapsed:?}",
        pool.len()
    );
    assert_eq!(result, Err(VerifyErrorKind::UnableToGetIssuerCertLocally));
}
