//! Certificates oxi-ssl builds, checked by each `openssl` oracle from
//! `oracles()`, and the same certificates built by the oracle.
//!
//! `self_signed_match_the_oracle` builds a self-signed CA certificate for
//! every signature algorithm oxi-ssl has keys for, with the fixture keys
//! under `oracle/4.1.1/keys/`, and the oracle builds the same fields with
//! `req -x509`. Every signing is deterministic (ML-DSA and SLH-DSA
//! `-sigopt deterministic:1`, ECDSA `-sigopt nonce-type:1`, EdDSA by
//! definition), so the two certificates must be equal byte for byte, and the
//! TBSCertificates are compared on their own first. The oracle reads
//! oxi-ssl's certificate with `x509 -noout -text`, which must print the
//! registry's name for the algorithm, and passes it with `verify
//! -check_ss_sig`; oxi-ssl verifies the oracle's.
//!
//! `chains_match_the_oracle` does the same for a CA and a leaf it issues,
//! across algorithm families, with ML-KEM, X25519 and X448 leaves, built by
//! the oracle with `x509 -new` and the extension sections of
//! `x509/inputs/chain.cnf`.
//!
//! Both tests change the last signature byte and the last serial-number byte
//! of oxi-ssl's certificates: the oracle reports a signature failure and
//! oxi-ssl refuses the signature. `hedged_signatures_verify_in_the_oracle`
//! signs with fresh randomness, and `serials_are_drawn_like_the_oracle`
//! compares drawn serial numbers.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use oxi_ssl::asn1::{DateTime, Reader};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::{PrivateKey, PublicKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, AuthorityKeyIdentifier, BasicConstraints, Certificate,
    CertificateBuilder, Error, ExtendedKeyUsage, Extension, GeneralName, KeyUsage, Name,
    SerialNumber, SubjectAltName, SubjectKeyIdentifier, Validity,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

const NOT_BEFORE: &str = "20260101000000Z";
const NOT_AFTER: &str = "20360101000000Z";

fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()))
}

/// Runs `openssl` and returns its stdout, panicking unless it succeeds.
fn stdout(oracle: &Oracle, dir: &Path, args: &[&str]) -> String {
    let output = run(oracle, dir, args);
    assert!(
        output.status.success(),
        "{} {args:?} in {}: {}{}",
        oracle.version,
        dir.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Runs `openssl verify` with `args`, which must fail with a signature
/// failure.
fn verify_fails(oracle: &Oracle, dir: &Path, args: &[&str]) {
    let output = run(oracle, dir, args);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.status.success() && text.contains("certificate signature failure"),
        "{} {args:?} in {}: {text}",
        oracle.version,
        dir.display()
    );
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn scratch(oracle: &Oracle, test: &str, name: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("x509_oracle")
        .join(format!("{major}.{minor}.{patch}"))
        .join(test)
        .join(name);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// The fixture key folder `keys/<set>/`.
fn key_dir(set: &str) -> PathBuf {
    vectors_dir().join("oracle/4.1.1/keys").join(set)
}

fn private_key(set: &str) -> PrivateKey {
    let path = key_dir(set).join("priv.pem");
    PrivateKey::from_pem(&read(&path)).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// `/C=US/O=oxi-ssl/CN=<common_name>`, with the string types `openssl req
/// -subj` writes.
fn name(common_name: &str) -> Name {
    Name::from_attributes([
        (attribute::COUNTRY, AttributeValue::Printable("US".into())),
        (
            attribute::ORGANIZATION,
            AttributeValue::Utf8("oxi-ssl".into()),
        ),
        (
            attribute::COMMON_NAME,
            AttributeValue::Utf8(common_name.into()),
        ),
    ])
}

fn subject_option(common_name: &str) -> String {
    format!("/C=US/O=oxi-ssl/CN={common_name}")
}

fn validity() -> Validity {
    Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    )
}

/// A signing key: its fixture folder, the digest ECDSA hashes with, and
/// the oracle's signing options.
#[derive(Clone, Copy)]
struct Signer {
    set: &'static str,
    digest: Option<(Digest, &'static str)>,
}

impl Signer {
    const fn new(set: &'static str) -> Self {
        Self { set, digest: None }
    }

    const fn ecdsa(set: &'static str, digest: Digest, option: &'static str) -> Self {
        Self {
            set,
            digest: Some((digest, option)),
        }
    }

    fn label(self) -> String {
        match self.digest {
            Some((_, option)) => format!("{}-{}", self.set, &option[1..]),
            None => self.set.to_string(),
        }
    }

    fn key(self) -> PrivateKey {
        private_key(self.set)
    }

    fn algorithm(self) -> Algorithm {
        let key = self.key().algorithm();
        Algorithm::for_key(key, self.digest.map(|(digest, _)| digest))
            .unwrap_or_else(|| panic!("{}: no registry row", self.label()))
    }

    fn options(self) -> Vec<String> {
        match self.digest {
            Some((_, option)) => vec![option.into(), "-sigopt".into(), "nonce-type:1".into()],
            None if self.set.starts_with("ED") => Vec::new(),
            None => vec!["-sigopt".into(), "deterministic:1".into()],
        }
    }
}

fn signers() -> Vec<Signer> {
    let mut signers: Vec<Signer> = [
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHAKE-256f",
        "ED25519",
        "ED448",
    ]
    .into_iter()
    .map(Signer::new)
    .collect();
    for curve in ["P-256", "P-384", "P-521"] {
        for (digest, option) in [
            (Digest::Sha224, "-sha224"),
            (Digest::Sha256, "-sha256"),
            (Digest::Sha384, "-sha384"),
            (Digest::Sha512, "-sha512"),
            (Digest::Sha3_224, "-sha3-224"),
            (Digest::Sha3_256, "-sha3-256"),
            (Digest::Sha3_384, "-sha3-384"),
            (Digest::Sha3_512, "-sha3-512"),
        ] {
            signers.push(Signer::ecdsa(curve, digest, option));
        }
    }
    signers
}

fn key_usage(bits: u16) -> Extension {
    Extension::from_value(true, &KeyUsage::new(bits).expect("usage"))
}

fn subject_key_id(key: &PublicKey) -> Extension {
    Extension::from_value(
        false,
        &SubjectKeyIdentifier::from_public_key(key).expect("SKID"),
    )
}

fn authority_key_id(issuer: &PublicKey) -> Extension {
    let akid = AuthorityKeyIdentifier {
        key_identifier: Some(
            SubjectKeyIdentifier::from_public_key(issuer)
                .expect("SKID")
                .0,
        ),
        ..AuthorityKeyIdentifier::default()
    };
    Extension::from_value(false, &akid)
}

fn ca_constraints() -> Extension {
    Extension::from_value(
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    )
}

/// The position of the serial number's last octet in the certificate.
fn serial_end(cert: &Certificate) -> usize {
    let der = cert.to_der();
    let mut tbs = Reader::new(cert.tbs_der()).read_sequence().expect("TBS");
    if cert.version() != oxi_ssl::x509::Version::V1 {
        tbs.read_explicit(0).expect("version");
    }
    let serial = tbs.read_element().expect("serial");
    der.subslice_range(serial.contents())
        .map(|range| range.end - 1)
        .expect("serial inside the certificate")
}

/// `cert` with a changed last signature byte and with a changed last serial
/// byte, written to `dir` as `<stem>-sig.pem` and `<stem>-serial.pem`.
/// oxi-ssl refuses both under `issuer`.
fn changed(
    cert: &Certificate,
    issuer: Option<&Certificate>,
    dir: &Path,
    stem: &str,
) -> [String; 2] {
    let der = cert.to_der();
    let mut files = [String::new(), String::new()];
    for (slot, (suffix, position)) in [("sig", der.len() - 1), ("serial", serial_end(cert))]
        .into_iter()
        .enumerate()
    {
        let mut bytes = der.to_vec();
        bytes[position] ^= 0x01;
        let changed = Certificate::from_der(&bytes).expect("a changed byte still reads");
        let issuer = issuer.unwrap_or(&changed);
        assert_eq!(
            changed.verify_issued_by(issuer),
            Err(Error::InvalidSignature),
            "{stem} with its {suffix} changed"
        );
        let file = format!("{stem}-{suffix}.pem");
        write(&dir.join(&file), changed.to_pem().as_bytes());
        files[slot] = file;
    }
    files
}

/// The oracles that sign with ML-DSA and SLH-DSA, 3.5 and later; each
/// older one is named on stderr as skipped.
fn post_quantum(all: &[Oracle]) -> impl Iterator<Item = &Oracle> {
    all.iter().filter(|oracle| {
        let usable = oracle.at_least(3, 5);
        if !usable {
            eprintln!("SKIP {}: no ML-DSA or SLH-DSA before 3.5", oracle.version);
        }
        usable
    })
}

/// The name `openssl x509 -text` prints after "Signature Algorithm:".
fn printed_algorithm(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("Signature Algorithm: "))
}

#[test]
fn self_signed_match_the_oracle() {
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP self_signed_match_the_oracle: no openssl oracle");
        return;
    }
    for oracle in post_quantum(&all) {
        let mut equal = 0;
        for (index, signer) in signers().into_iter().enumerate() {
            let label = signer.label();
            let dir = scratch(oracle, "self", &label);
            let key = signer.key();
            let public = key.public_key();
            let algorithm = signer.algorithm();
            let serial = 4096 + u64::try_from(index).expect("index");
            let ours = CertificateBuilder::new(
                SerialNumber::from(serial),
                name(&label),
                validity(),
                name(&label),
                &public,
            )
            .extension(ca_constraints())
            .extension(subject_key_id(&public))
            .extension(key_usage(
                KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN,
            ))
            .sign_deterministic(&key, algorithm)
            .unwrap_or_else(|err| panic!("{label}: {err}"));
            write(&dir.join("ours.pem"), ours.to_pem().as_bytes());
            let text = stdout(
                oracle,
                &dir,
                &["x509", "-in", "ours.pem", "-noout", "-text"],
            );
            assert_eq!(
                printed_algorithm(&text),
                Some(algorithm.name()),
                "{} {label}: the registry name is the printed one",
                oracle.version
            );
            stdout(
                oracle,
                &dir,
                &["verify", "-check_ss_sig", "-CAfile", "ours.pem", "ours.pem"],
            );

            let key_file = key_dir(signer.set).join("priv.pem");
            let key_file = key_file.to_str().expect("UTF-8 path");
            let subject = subject_option(&label);
            let serial_text = serial.to_string();
            let mut args: Vec<String> = [
                "req",
                "-x509",
                "-new",
                "-key",
                key_file,
                "-subj",
                &subject,
                "-set_serial",
                &serial_text,
                "-not_before",
                NOT_BEFORE,
                "-not_after",
                NOT_AFTER,
            ]
            .map(String::from)
            .to_vec();
            args.extend(signer.options());
            for extension in [
                "basicConstraints=critical,CA:TRUE",
                "subjectKeyIdentifier=hash",
                "keyUsage=critical,keyCertSign,cRLSign,digitalSignature",
                "authorityKeyIdentifier=none",
            ] {
                args.extend(["-addext".to_string(), extension.to_string()]);
            }
            args.extend(["-out".to_string(), "theirs.pem".to_string()]);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            stdout(oracle, &dir, &args);
            let theirs = Certificate::from_pem(&read(&dir.join("theirs.pem")))
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_eq!(
                theirs.tbs_der(),
                ours.tbs_der(),
                "{} {label}: TBSCertificate",
                oracle.version
            );
            theirs
                .verify_issued_by(&theirs)
                .unwrap_or_else(|err| panic!("{} {label}: {err}", oracle.version));
            ours.verify_issued_by(&theirs)
                .unwrap_or_else(|err| panic!("{} {label}: {err}", oracle.version));
            assert_eq!(
                theirs.to_der(),
                ours.to_der(),
                "{} {label}: deterministic signature",
                oracle.version
            );
            equal += 1;

            for file in changed(&ours, None, &dir, "ours") {
                verify_fails(
                    oracle,
                    &dir,
                    &["verify", "-check_ss_sig", "-CAfile", &file, &file],
                );
            }
        }
        assert_eq!(equal, 41);
        // oxi-ssl cannot sign with RSA yet: the registry names of the RSA
        // fixtures are checked against the oracle's text instead.
        let fixtures = vectors_dir().join("oracle/4.1.1/x509/self");
        for file in ["RSA-SHA256.pem", "RSA-PSS-SHA256.pem", "RSA-PSS-KEY.pem"] {
            let path = fixtures.join(file);
            let cert = Certificate::from_pem(&read(&path)).expect(file);
            let path = path.to_str().expect("UTF-8 path");
            let text = stdout(oracle, &fixtures, &["x509", "-in", path, "-noout", "-text"]);
            assert_eq!(
                printed_algorithm(&text),
                cert.signature_algorithm().algorithm().map(Algorithm::name),
                "{} {file}",
                oracle.version
            );
        }
        eprintln!(
            "x509 oracle {}: {equal} self-signed certificates equal byte for byte",
            oracle.version
        );
    }
}

/// A chain: the CA's signer, and the leaf's key folder with its extension
/// section.
struct Chain {
    name: &'static str,
    ca: Signer,
    leaf: &'static str,
    section: &'static str,
}

fn chains() -> Vec<Chain> {
    let chain = |name, ca, leaf, section| Chain {
        name,
        ca,
        leaf,
        section,
    };
    vec![
        chain("ml-dsa", Signer::new("ML-DSA-87"), "ML-DSA-44", "leaf"),
        chain(
            "slh-dsa",
            Signer::new("SLH-DSA-SHAKE-128f"),
            "SLH-DSA-SHA2-128f",
            "leaf",
        ),
        chain("mixed", Signer::new("ML-DSA-65"), "P-256", "leaf"),
        chain("mixed-ed", Signer::new("ML-DSA-44"), "ED25519", "leaf"),
        chain("eddsa", Signer::new("ED448"), "ED25519", "leaf"),
        chain(
            "ecdsa",
            Signer::ecdsa("P-384", Digest::Sha384, "-sha384"),
            "P-256",
            "leaf",
        ),
        chain("ml-kem-512", Signer::new("ML-DSA-65"), "ML-KEM-512", "kem"),
        chain("ml-kem-768", Signer::new("ML-DSA-65"), "ML-KEM-768", "kem"),
        chain(
            "ml-kem-1024",
            Signer::new("ML-DSA-65"),
            "ML-KEM-1024",
            "kem",
        ),
        chain("x25519", Signer::new("ML-DSA-65"), "X25519", "kex"),
        chain("x448", Signer::new("ML-DSA-65"), "X448", "kex"),
    ]
}

/// The extensions of `section` in `x509/inputs/chain.cnf`, in the order
/// `openssl x509 -new -extfile` writes them.
fn leaf_extensions(section: &str, subject: &PublicKey, issuer: &PublicKey) -> Vec<Extension> {
    // basicConstraints=CA:FALSE: an empty SEQUENCE in DER.
    let not_ca = Extension::from_value(
        false,
        &BasicConstraints {
            ca: false,
            path_len_constraint: None,
        },
    );
    match section {
        "leaf" => vec![
            not_ca,
            key_usage(KeyUsage::DIGITAL_SIGNATURE),
            Extension::from_value(
                false,
                &ExtendedKeyUsage(vec![
                    ExtendedKeyUsage::SERVER_AUTH,
                    ExtendedKeyUsage::CLIENT_AUTH,
                ]),
            ),
            Extension::from_value(
                false,
                &SubjectAltName(vec![
                    GeneralName::DnsName("leaf.example".into()),
                    GeneralName::IpAddress(vec![127, 0, 0, 1]),
                ]),
            ),
            subject_key_id(subject),
            authority_key_id(issuer),
        ],
        "kem" | "kex" => vec![
            not_ca,
            key_usage(if section == "kem" {
                KeyUsage::KEY_ENCIPHERMENT
            } else {
                KeyUsage::KEY_AGREEMENT
            }),
            subject_key_id(subject),
            authority_key_id(issuer),
        ],
        _ => panic!("no section {section}"),
    }
}

#[test]
fn chains_match_the_oracle() {
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP chains_match_the_oracle: no openssl oracle");
        return;
    }
    let cnf = vectors_dir().join("oracle/4.1.1/x509/inputs/chain.cnf");
    let cnf = cnf.to_str().expect("UTF-8 path");
    for oracle in post_quantum(&all) {
        for chain in chains() {
            let dir = scratch(oracle, "chain", chain.name);
            let ca_key = chain.ca.key();
            let ca_public = ca_key.public_key();
            let ca_algorithm = chain.ca.algorithm();
            let leaf_public = private_key(chain.leaf).public_key();
            let ca_name = format!("{}-ca", chain.name);
            let leaf_name = format!("{}-leaf", chain.name);

            let ours_ca = CertificateBuilder::new(
                SerialNumber::from(1),
                name(&ca_name),
                validity(),
                name(&ca_name),
                &ca_public,
            )
            .extension(ca_constraints())
            .extension(key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN))
            .extension(subject_key_id(&ca_public))
            .sign_deterministic(&ca_key, ca_algorithm)
            .unwrap_or_else(|err| panic!("{ca_name}: {err}"));
            let mut builder = CertificateBuilder::new(
                SerialNumber::from(2),
                name(&ca_name),
                validity(),
                name(&leaf_name),
                &leaf_public,
            );
            for extension in leaf_extensions(chain.section, &leaf_public, &ca_public) {
                builder = builder.extension(extension);
            }
            let ours_leaf = builder
                .sign_deterministic(&ca_key, ca_algorithm)
                .unwrap_or_else(|err| panic!("{leaf_name}: {err}"));
            write(&dir.join("ours-ca.pem"), ours_ca.to_pem().as_bytes());
            write(&dir.join("ours-leaf.pem"), ours_leaf.to_pem().as_bytes());
            stdout(
                oracle,
                &dir,
                &["x509", "-in", "ours-leaf.pem", "-noout", "-text"],
            );
            stdout(
                oracle,
                &dir,
                &[
                    "verify",
                    "-check_ss_sig",
                    "-CAfile",
                    "ours-ca.pem",
                    "ours-leaf.pem",
                ],
            );

            let ca_key_file = key_dir(chain.ca.set).join("priv.pem");
            let ca_key_file = ca_key_file.to_str().expect("UTF-8 path");
            let leaf_pub_file = key_dir(chain.leaf).join("pub.pem");
            let leaf_pub_file = leaf_pub_file.to_str().expect("UTF-8 path");
            let ca_subject = subject_option(&ca_name);
            let leaf_subject = subject_option(&leaf_name);
            let options = chain.ca.options();
            let options: Vec<&str> = options.iter().map(String::as_str).collect();
            let dates = ["-not_before", NOT_BEFORE, "-not_after", NOT_AFTER];
            let mut ca_args = vec![
                "x509",
                "-new",
                "-key",
                ca_key_file,
                "-set_subject",
                &ca_subject,
                "-set_serial",
                "1",
            ];
            ca_args.extend(dates);
            ca_args.extend(&options);
            ca_args.extend([
                "-extfile",
                cnf,
                "-extensions",
                "root",
                "-out",
                "theirs-ca.pem",
            ]);
            stdout(oracle, &dir, &ca_args);
            let mut leaf_args = vec![
                "x509",
                "-new",
                "-force_pubkey",
                leaf_pub_file,
                "-set_subject",
                &leaf_subject,
                "-CA",
                "theirs-ca.pem",
                "-CAkey",
                ca_key_file,
                "-set_serial",
                "2",
            ];
            leaf_args.extend(dates);
            leaf_args.extend(&options);
            leaf_args.extend([
                "-extfile",
                cnf,
                "-extensions",
                chain.section,
                "-out",
                "theirs-leaf.pem",
            ]);
            stdout(oracle, &dir, &leaf_args);

            let theirs_ca = Certificate::from_pem(&read(&dir.join("theirs-ca.pem")))
                .unwrap_or_else(|err| panic!("{ca_name}: {err}"));
            let theirs_leaf = Certificate::from_pem(&read(&dir.join("theirs-leaf.pem")))
                .unwrap_or_else(|err| panic!("{leaf_name}: {err}"));
            for (ours, theirs, issuer, what) in [
                (&ours_ca, &theirs_ca, &theirs_ca, &ca_name),
                (&ours_leaf, &theirs_leaf, &theirs_ca, &leaf_name),
            ] {
                assert_eq!(
                    theirs.tbs_der(),
                    ours.tbs_der(),
                    "{} {what}: TBSCertificate",
                    oracle.version
                );
                theirs
                    .verify_issued_by(issuer)
                    .unwrap_or_else(|err| panic!("{} {what}: {err}", oracle.version));
                assert_eq!(
                    theirs.to_der(),
                    ours.to_der(),
                    "{} {what}: deterministic signature",
                    oracle.version
                );
            }

            for file in changed(&ours_leaf, Some(&ours_ca), &dir, "ours-leaf") {
                verify_fails(
                    oracle,
                    &dir,
                    &["verify", "-check_ss_sig", "-CAfile", "ours-ca.pem", &file],
                );
            }
        }
        eprintln!(
            "x509 oracle {}: {} chains equal byte for byte",
            oracle.version,
            chains().len()
        );
    }
}

#[test]
fn hedged_signatures_verify_in_the_oracle() {
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP hedged_signatures_verify_in_the_oracle: no openssl oracle");
        return;
    }
    let mut rng = SystemRng;
    for oracle in post_quantum(&all) {
        for signer in [
            Signer::new("ML-DSA-65"),
            Signer::new("SLH-DSA-SHA2-128f"),
            Signer::ecdsa("P-256", Digest::Sha256, "-sha256"),
        ] {
            let label = signer.label();
            let dir = scratch(oracle, "hedged", &label);
            let key = signer.key();
            let public = key.public_key();
            let serial = SerialNumber::generate(&mut rng).expect("rng");
            let build = |rng: &mut SystemRng| {
                CertificateBuilder::new(
                    serial.clone(),
                    name(&label),
                    validity(),
                    name(&label),
                    &public,
                )
                .extension(ca_constraints())
                .extension(subject_key_id(&public))
                .sign(&key, signer.algorithm(), rng)
                .unwrap_or_else(|err| panic!("{label}: {err}"))
            };
            let first = build(&mut rng);
            let second = build(&mut rng);
            assert_eq!(first.tbs_der(), second.tbs_der());
            assert_ne!(
                first.signature_value(),
                second.signature_value(),
                "{label}: two hedged signatures differ"
            );
            write(&dir.join("hedged.pem"), first.to_pem().as_bytes());
            stdout(
                oracle,
                &dir,
                &[
                    "verify",
                    "-check_ss_sig",
                    "-CAfile",
                    "hedged.pem",
                    "hedged.pem",
                ],
            );
        }
    }
}

/// Serial numbers the oracle draws for `req -x509` without `-set_serial`,
/// and the ones `SerialNumber::generate` draws, are positive INTEGERs of at
/// most 20 octets. 4.1.1 draws 159 bits, so 20 octets with the top bit
/// clear is the common length on both sides.
#[test]
fn serials_are_drawn_like_the_oracle() {
    let mut rng = SystemRng;
    let mut ours_twenty = 0;
    for _ in 0..1000 {
        let serial = SerialNumber::generate(&mut rng).expect("rng");
        assert!(serial.is_positive());
        assert!(serial.as_bytes().len() <= 20);
        if serial.as_bytes().len() == 20 {
            ours_twenty += 1;
        }
    }
    assert!(ours_twenty > 950, "{ours_twenty} of 1000 are 20 octets");
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP serials_are_drawn_like_the_oracle: no openssl oracle");
        return;
    }
    let key = key_dir("ED25519").join("priv.pem");
    let key = key.to_str().expect("UTF-8 path");
    for oracle in &all {
        let dir = scratch(oracle, "serial", "ED25519");
        let mut lengths = Vec::new();
        for _ in 0..20 {
            stdout(
                oracle,
                &dir,
                &[
                    "req",
                    "-x509",
                    "-new",
                    "-key",
                    key,
                    "-subj",
                    "/CN=serial",
                    "-out",
                    "drawn.pem",
                ],
            );
            let cert = Certificate::from_pem(&read(&dir.join("drawn.pem"))).expect("drawn");
            assert!(cert.serial_number().is_positive());
            lengths.push(cert.serial_number().as_bytes().len());
        }
        assert!(lengths.iter().all(|&length| length <= 20), "{lengths:?}");
        eprintln!(
            "x509 oracle {}: req -x509 serial lengths {lengths:?}",
            oracle.version
        );
    }
}
