//! Trust stores against each `openssl` oracle: the subject-name hash
//! `x509 -subject_hash` prints and `-CApath` files certificates under, name
//! comparison in path building, and loading a directory `openssl rehash`
//! made.
//!
//! The hash is checked on every certificate of the system bundle and on
//! self-signed certificates whose subjects probe the canonical form: case,
//! white space, string types, multi-valued RDNs, and values that are not
//! strings.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use oxi_ssl::asn1::{DateTime, ObjectIdentifier, Tag};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, Any, AttributeTypeAndValue, AttributeValue, BasicConstraints, Certificate,
    CertificateBuilder, Extension, Name, RelativeDistinguishedName, TrustStore, Validity,
    VerifyOptions, subject_hash, verify,
};
use oxi_ssl_conformance::ChildDeadline;
use oxi_ssl_conformance::{Oracle, oracles};

const SYSTEM_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(SigningKey::from_seed(&[seed; 32]))
}

fn validity() -> Validity {
    Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    )
}

/// A certificate for `subject_key`'s public key named `subject`, issued by
/// `issuer_name` and signed with `issuer_key`.
fn issue(
    subject: Name,
    subject_key: &PrivateKey,
    issuer: Name,
    issuer_key: &PrivateKey,
    ca: bool,
) -> Certificate {
    let algorithm = Algorithm::for_key(issuer_key.algorithm(), None).expect("Ed25519");
    CertificateBuilder::new(
        1.into(),
        issuer,
        validity(),
        subject,
        &subject_key.public_key(),
    )
    .extension(Extension::from_value(
        true,
        &BasicConstraints {
            ca,
            path_len_constraint: None,
        },
    ))
    .sign_deterministic(issuer_key, algorithm)
    .expect("sign")
}

/// A self-signed CA certificate named `name`; an empty name, which no
/// certificate may have as its issuer, gets an issuer of its own.
fn self_signed(name: Name, seed: u8) -> Certificate {
    let key = key(seed);
    let issuer = if name.is_empty() {
        single(
            attribute::COMMON_NAME,
            AttributeValue::Utf8("issuer of an empty subject".into()),
        )
    } else {
        name.clone()
    };
    issue(name, &key, issuer, &key, true)
}

fn single(oid: ObjectIdentifier, value: AttributeValue) -> Name {
    Name::from_attributes([(oid, value)])
}

/// Subjects that probe the canonical form, each with a label.
fn probe_names() -> Vec<(&'static str, Name)> {
    let utf8 = |text: &str| AttributeValue::Utf8(text.into());
    let multi = |values: Vec<(ObjectIdentifier, AttributeValue)>| {
        Name::new(vec![
            RelativeDistinguishedName::new(
                values
                    .into_iter()
                    .map(|(oid, value)| AttributeTypeAndValue::new(oid, value))
                    .collect(),
            )
            .expect("rdn"),
        ])
    };
    vec![
        ("utf8", single(attribute::COMMON_NAME, utf8("Root CA"))),
        (
            "printable with spaces",
            single(
                attribute::COMMON_NAME,
                AttributeValue::Printable("  ROOT   CA  ".into()),
            ),
        ),
        (
            "non-ASCII capitals",
            single(attribute::COMMON_NAME, utf8("Ünïcode ÉCOLE")),
        ),
        (
            "tab and newline",
            single(attribute::COMMON_NAME, utf8("tab\there\nnew  line")),
        ),
        (
            "vertical tab and form feed",
            single(attribute::COMMON_NAME, utf8("x\u{b}\u{c}y")),
        ),
        (
            "no-break space",
            single(attribute::COMMON_NAME, utf8("a\u{a0}b")),
        ),
        (
            "multi-valued RDN reordered by folding",
            multi(vec![
                (attribute::COMMON_NAME, utf8("B")),
                (
                    attribute::COMMON_NAME,
                    AttributeValue::Printable("a".into()),
                ),
            ]),
        ),
        (
            "BMPString",
            single(
                attribute::ORGANIZATION,
                AttributeValue::Bmp("Bmp Name".into()),
            ),
        ),
        (
            "UniversalString",
            single(
                attribute::ORGANIZATIONAL_UNIT,
                AttributeValue::Universal("Universal Name".into()),
            ),
        ),
        (
            "emailAddress",
            single(
                attribute::EMAIL_ADDRESS,
                AttributeValue::Ia5("Admin@Example.COM".into()),
            ),
        ),
        (
            "domainComponent",
            single(
                attribute::DOMAIN_COMPONENT,
                AttributeValue::Ia5("Example".into()),
            ),
        ),
        (
            "NumericString",
            single(
                attribute::COMMON_NAME,
                AttributeValue::Numeric("123  456".into()),
            ),
        ),
        (
            "TeletexString",
            single(
                attribute::COMMON_NAME,
                AttributeValue::Teletex(b"T61 Name".to_vec()),
            ),
        ),
        ("empty", Name::default()),
        (
            "three RDNs",
            Name::from_attributes([
                (attribute::COUNTRY, AttributeValue::Printable("US".into())),
                (attribute::ORGANIZATION, utf8("Oxi-SSL")),
                (attribute::COMMON_NAME, utf8("Mixed Case")),
            ]),
        ),
    ]
}

fn run(oracle: &Oracle, args: &[&str], input: &[u8], dir: Option<&Path>) -> String {
    let mut command = oracle.command();
    command
        .args(args)
        .env("OPENSSL_CONF", "/dev/null")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    let mut child = command.spawn().expect("spawn oracle");
    oxi_ssl_conformance::send_input(&mut child, input);
    let output = child.wait_with_output_in_time().expect("oracle output");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text.trim().to_string()
}

fn oracle_hash(oracle: &Oracle, certificate: &Certificate) -> String {
    run(
        oracle,
        &["x509", "-noout", "-subject_hash"],
        certificate.to_pem().as_bytes(),
        None,
    )
}

fn scratch(oracle: &Oracle, name: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("x509-path-truststore")
        .join(format!("{major}.{minor}.{patch}"))
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clear scratch");
    }
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

#[test]
fn subject_hash_matches_the_oracle_on_the_system_bundle() {
    let Ok(bundle) = fs::read(SYSTEM_BUNDLE) else {
        eprintln!("SKIP x509_path_truststore: no {SYSTEM_BUNDLE}");
        return;
    };
    let certificates = Certificate::from_pem_all(&bundle).expect("bundle");
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_path_truststore: no oracle");
        return;
    }
    for oracle in &oracles {
        let mut checked = 0;
        for certificate in &certificates {
            let ours = format!("{:08x}", subject_hash(certificate.subject()));
            assert_eq!(oracle_hash(oracle, certificate), ours, "{}", oracle.version);
            checked += 1;
        }
        eprintln!(
            "{}: {checked} system certificates hash alike",
            oracle.version
        );
        assert_eq!(checked, certificates.len());
    }
}

/// Names that make both oracles refuse to load a certificate, a
/// VisibleString commonName and an INTEGER value (`x509_names.rs`,
/// `value_types_read_as_the_oracles_read_them`), are not signed: the
/// library refuses to read them too.
#[test]
fn names_the_oracles_cannot_load_are_not_signed() {
    for (oid, value) in [
        (
            attribute::COMMON_NAME,
            AttributeValue::Visible("Visible  Name".into()),
        ),
        (
            ObjectIdentifier::from_dotted("1.2.3.4"),
            AttributeValue::Other(Any::new(Tag::INTEGER, &[5])),
        ),
    ] {
        let name = single(oid, value);
        let key = key(1);
        let algorithm = Algorithm::for_key(key.algorithm(), None).expect("Ed25519");
        let signed =
            CertificateBuilder::new(1.into(), name.clone(), validity(), name, &key.public_key())
                .sign_deterministic(&key, algorithm);
        assert_eq!(signed.err(), Some(oxi_ssl::x509::Error::InvalidValue));
    }
}

#[test]
fn subject_hash_matches_the_oracle_on_probe_names() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_path_truststore: no oracle");
        return;
    }
    let probes = probe_names();
    for oracle in &oracles {
        let mut differ = Vec::new();
        for (index, (label, name)) in probes.iter().enumerate() {
            let certificate = self_signed(name.clone(), u8::try_from(index).expect("few"));
            let ours = format!("{:08x}", subject_hash(certificate.subject()));
            let theirs = oracle_hash(oracle, &certificate);
            eprintln!(
                "{}: {label}: oxi-ssl {ours}, oracle {theirs}",
                oracle.version
            );
            if ours != theirs {
                differ.push(*label);
            }
        }
        assert_eq!(differ, Vec::<&str>::new(), "{}", oracle.version);
        eprintln!(
            "{}: {} probe names hash alike",
            oracle.version,
            probes.len()
        );
    }
}

/// A leaf whose issuer name differs from its CA's subject only in case,
/// spaces, and string type chains to it in both.
#[test]
fn issuer_names_match_after_folding() {
    let ca_key = key(100);
    let ca_name = single(
        attribute::COMMON_NAME,
        AttributeValue::Utf8("Root  CA".into()),
    );
    let ca = issue(ca_name.clone(), &ca_key, ca_name, &ca_key, true);
    let folded = single(
        attribute::COMMON_NAME,
        AttributeValue::Printable(" root ca ".into()),
    );
    let leaf_name = single(attribute::COMMON_NAME, AttributeValue::Utf8("leaf".into()));
    let leaf = issue(leaf_name, &key(101), folded, &ca_key, false);
    let mut store = TrustStore::new();
    store.add(ca.clone());
    let options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("date"));
    assert!(verify(&leaf, &[], &store, &options).is_ok());
    for oracle in oracles() {
        let dir = scratch(&oracle, "folded");
        fs::write(dir.join("ca.pem"), ca.to_pem()).expect("ca");
        fs::write(dir.join("leaf.pem"), leaf.to_pem()).expect("leaf");
        let out = run(
            &oracle,
            &[
                "verify",
                "-CAfile",
                "ca.pem",
                "-attime",
                "1780272000",
                "leaf.pem",
            ],
            b"",
            Some(&dir),
        );
        assert_eq!(out, "leaf.pem: OK", "{}", oracle.version);
    }
}

/// `openssl rehash` names links `HASH.N`; the store loads what they name,
/// and nothing under a wrong hash or after a gap in the numbers.
#[test]
fn ca_path_loads_what_rehash_links() {
    let oracles = oracles();
    let Some(oracle) = oracles.first() else {
        eprintln!("SKIP x509_path_truststore: no oracle");
        return;
    };
    let dir = scratch(oracle, "capath");
    let probes = probe_names();
    for (index, (_, name)) in probes.iter().enumerate() {
        let certificate = self_signed(name.clone(), u8::try_from(index).expect("few"));
        fs::write(dir.join(format!("probe-{index}.pem")), certificate.to_pem()).expect("write");
    }
    let out = run(oracle, &["rehash", "."], b"", Some(&dir));
    let links = fs::read_dir(&dir)
        .expect("dir")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains('.'))
        .filter(|entry| !entry.file_name().to_string_lossy().ends_with(".pem"))
        .count();
    let linked = probes.len();
    assert_eq!(links, linked, "rehash: {out}");
    let mut store = TrustStore::new();
    assert_eq!(store.add_ca_path(&dir).expect("load"), linked);

    let stray = self_signed(
        single(attribute::COMMON_NAME, AttributeValue::Utf8("stray".into())),
        200,
    );
    let gap = self_signed(
        single(attribute::COMMON_NAME, AttributeValue::Utf8("gap".into())),
        201,
    );
    let gap_hash = subject_hash(gap.subject());
    fs::write(dir.join("00000000.0"), stray.to_pem()).expect("stray");
    fs::write(dir.join(format!("{gap_hash:08x}.1")), gap.to_pem()).expect("gap");
    let mut store = TrustStore::new();
    assert_eq!(store.add_ca_path(&dir).expect("load"), linked);
    assert!(!store.contains(&stray) && !store.contains(&gap));
    fs::remove_dir_all(&dir).expect("clean");
}

#[test]
fn ca_file_reads_the_system_bundle() {
    let Ok(bundle) = fs::read(SYSTEM_BUNDLE) else {
        eprintln!("SKIP x509_path_truststore: no {SYSTEM_BUNDLE}");
        return;
    };
    let mut store = TrustStore::new();
    let added = store.add_ca_file(SYSTEM_BUNDLE).expect("bundle");
    assert_eq!(
        added,
        Certificate::from_pem_all(&bundle).expect("bundle").len()
    );
    eprintln!("{SYSTEM_BUNDLE}: {added} anchors");
    let first = store.certificates().next().expect("one").clone();
    let mut der_store = TrustStore::new();
    assert_eq!(der_store.add_ca_file_contents(first.to_der()), Ok(1));
    assert!(der_store.contains(&first));
}
