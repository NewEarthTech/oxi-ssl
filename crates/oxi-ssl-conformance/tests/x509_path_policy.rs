//! The policy graph on RFC 9618's adversarial chain (section 3.2): every CA
//! asserts N policies and maps each to all N, so the RFC 5280 policy tree
//! has N^depth leaves while the RFC 9618 graph keeps N nodes per depth.
//!
//! The chain is verified with `-explicit_policy`, so the policies decide
//! the verdict, and the time is printed next to each oracle's for the same
//! files under `-explicit_policy -policy 2.5.29.32.0` (OpenSSL starts from
//! an empty user-initial-policy-set otherwise). An oracle run is stopped
//! after [`ORACLE_LIMIT`].

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl::asn1::{DateTime, ObjectIdentifier};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder,
    CertificatePolicies, Extension, Name, PolicyInformation, PolicyMapping, PolicyMappings,
    TrustStore, Validity, VerifyOptions, verify,
};
use oxi_ssl_conformance::ChildDeadline;
use oxi_ssl_conformance::oracles;

/// Policies per certificate.
const POLICIES: u64 = 16;
/// Intermediates between the root and the leaf.
const INTERMEDIATES: usize = 10;
const ORACLE_LIMIT: Duration = Duration::from_secs(60);

fn policy(index: u64) -> ObjectIdentifier {
    format!("1.3.6.1.4.1.99999.7.{index}")
        .parse()
        .expect("policy")
}

fn name(text: &str) -> Name {
    Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
}

/// Root, `INTERMEDIATES` CAs that each assert every policy and map each to
/// every other, and a leaf that asserts every policy.
fn chain() -> Vec<Certificate> {
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let policies = CertificatePolicies(
        (0..POLICIES)
            .map(|index| PolicyInformation {
                policy: policy(index),
                qualifiers: Vec::new(),
            })
            .collect(),
    );
    let mappings = PolicyMappings(
        (0..POLICIES)
            .flat_map(|from| {
                (0..POLICIES).map(move |to| PolicyMapping {
                    issuer_domain_policy: policy(from),
                    subject_domain_policy: policy(to),
                })
            })
            .collect(),
    );
    let count = INTERMEDIATES + 2;
    let keys: Vec<PrivateKey> = (0..count)
        .map(|seed| {
            PrivateKey::from(SigningKey::from_seed(
                &[u8::try_from(seed).expect("seed"); 32],
            ))
        })
        .collect();
    let algorithm = Algorithm::for_key(keys[0].algorithm(), None).expect("Ed25519");
    let names: Vec<Name> = (0..count).map(|i| name(&format!("policy {i}"))).collect();
    (0..count)
        .map(|index| {
            let issuer = index.saturating_sub(1);
            let ca = index + 1 < count;
            let mut builder = CertificateBuilder::new(
                u64::try_from(index + 1).expect("serial").into(),
                names[issuer].clone(),
                validity,
                names[index].clone(),
                &keys[index].public_key(),
            )
            .extension(Extension::from_value(
                true,
                &BasicConstraints {
                    ca,
                    path_len_constraint: None,
                },
            ));
            if index > 0 {
                builder = builder.extension(Extension::from_value(false, &policies));
            }
            if index > 0 && ca {
                builder = builder.extension(Extension::from_value(false, &mappings));
            }
            builder
                .sign_deterministic(&keys[issuer], algorithm)
                .expect("sign")
        })
        .collect()
}

fn oracle_run(oracle: &oxi_ssl_conformance::Oracle, dir: &Path) -> (String, Duration) {
    let start = Instant::now();
    let mut child = Command::new(&oracle.path)
        .args([
            "verify",
            "-CAfile",
            "root.pem",
            "-untrusted",
            "untrusted.pem",
            "-attime",
            "1780272000",
            "-explicit_policy",
            "-policy",
            "2.5.29.32.0",
            "leaf.pem",
        ])
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oracle");
    loop {
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        if start.elapsed() > ORACLE_LIMIT {
            child.kill().expect("stop the oracle run this test started");
            let _ = child.wait();
            return (format!("stopped after {ORACLE_LIMIT:?}"), start.elapsed());
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output_in_time().expect("output");
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    let verdict = text
        .lines()
        .find(|line| line.contains(" depth lookup: ") || line.ends_with(": OK"))
        .map(str::to_string)
        .or_else(|| {
            let line = text.lines().find(|line| line.contains("routines:"))?;
            let (_, routine) = line.split_once("routines:")?;
            Some(format!("fails in {}", routine.split(":crypto").next()?))
        })
        .unwrap_or_else(|| "no verdict".to_string());
    (verdict, start.elapsed())
}

#[test]
fn the_exponential_policy_chain_verifies_in_linear_time() {
    let chain = chain();
    let (root, rest) = chain.split_first().expect("root");
    let (leaf, intermediates) = rest.split_last().expect("leaf");
    let mut store = TrustStore::new();
    store.add(root.clone());
    let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("date"));
    options.explicit_policy = true;
    let start = Instant::now();
    let path = verify(leaf, intermediates, &store, &options).expect("valid");
    let elapsed = start.elapsed();
    assert_eq!(
        path.policies().len(),
        usize::try_from(POLICIES).expect("count")
    );
    let leaves = f64::from(u32::try_from(POLICIES).expect("small"))
        .powi(i32::try_from(INTERMEDIATES + 1).expect("depth"));
    eprintln!(
        "oxi-ssl: {POLICIES} policies, {INTERMEDIATES} intermediates ({leaves:.1e} RFC 5280 tree leaves): OK, {} policies valid, {elapsed:?}",
        path.policies().len()
    );
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");

    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_path_policy oracles: no oracle");
        return;
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("x509-path-policy");
    fs::create_dir_all(&dir).expect("scratch");
    fs::write(dir.join("root.pem"), root.to_pem()).expect("root");
    fs::write(
        dir.join("untrusted.pem"),
        intermediates
            .iter()
            .map(Certificate::to_pem)
            .collect::<String>(),
    )
    .expect("pool");
    fs::write(dir.join("leaf.pem"), leaf.to_pem()).expect("leaf");
    for oracle in &oracles {
        let (verdict, elapsed) = oracle_run(oracle, &dir);
        eprintln!("{}: {verdict}, {elapsed:?}", oracle.version);
    }
    fs::remove_dir_all(&dir).expect("clean");
}
