//! Certificate requests (PKCS #10, RFC 2986): the oracles' requests read
//! and written back, requests oxi-ssl builds checked by each oracle, and
//! certificates issued from requests.
//!
//! - `fixture_requests_read_write_back_and_verify`: every request of
//!   `scripts/x509-csr-fixtures.sh` (`oracle/<version>/x509-csr/`) reads in
//!   PEM and DER, writes back byte for byte, passes its self-signature check
//!   and reads its attributes typed.
//! - `oxi_requests_match_the_oracle`: for every signing family the builder
//!   signs with, oxi-ssl builds a request from the fixture key with and
//!   without an extensionRequest, and `openssl req -new` builds the same;
//!   the two must be equal byte for byte (RSASSA-PSS draws its salt, so
//!   there both must only verify). Each oracle passes oxi-ssl's with `req
//!   -verify` and refuses it with its last signature byte changed, as
//!   oxi-ssl does.
//! - `attributes_match_the_oracle`: challengePassword and unstructuredName,
//!   built both ways.
//! - `certificates_from_requests_match_the_oracle`: a certificate issued
//!   from a request with `-copy_extensions copy`, built both ways.
//! - `truncations_and_changes_never_panic`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use oxi_ssl::asn1::DateTime;
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder,
    CertificateRequest, CertificateRequestBuilder, CopyExtensions, Error, ExtendedKeyUsage,
    Extension, ExtensionValue, GeneralName, KeyUsage, Name, RequestAttribute, RsaPssParameters,
    SignatureAlgorithm, SubjectAltName, Validity,
};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn csr_root(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("x509-csr")
}

fn fixture_files(version: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let root = csr_root(version);
    let mut folders: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap_or_else(|err| panic!("{}: {err}", root.display()))
        .map(|entry| entry.expect("entry").path())
        .collect();
    folders.sort();
    for folder in folders {
        let mut names: Vec<PathBuf> = fs::read_dir(&folder)
            .expect("folder")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                name.ends_with(".csr.pem") || name.ends_with(".csr.der")
            })
            .collect();
        names.sort();
        files.extend(names);
    }
    files
}

fn load(path: &Path) -> CertificateRequest {
    let bytes = read(path);
    if path.extension().is_some_and(|ext| ext == "pem") {
        CertificateRequest::from_pem(&bytes)
    } else {
        CertificateRequest::from_der(&bytes)
    }
    .unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn fixture_requests_read_write_back_and_verify() {
    for version in VERSIONS {
        let mut checked = 0;
        for path in fixture_files(version) {
            let request = load(&path);
            let bytes = read(&path);
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.ends_with(".der") {
                assert_eq!(request.to_der(), bytes, "{}", path.display());
            } else if name == "newhdr.csr.pem" {
                assert!(String::from_utf8_lossy(&bytes).contains("NEW CERTIFICATE REQUEST"));
                assert_eq!(
                    request
                        .to_pem()
                        .replace("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"),
                    String::from_utf8_lossy(&bytes)
                );
            } else {
                assert_eq!(request.to_pem().as_bytes(), bytes, "{}", path.display());
            }
            assert_eq!(
                request.verify_self_signature(),
                Ok(()),
                "{}",
                path.display()
            );
            let extensions = request.requested_extensions().map_or(0, |e| e.len());
            let expected = match name {
                n if n.starts_with("ext.")
                    || n.starts_with("both-ext.")
                    || n.starts_with("empty-subject.") =>
                {
                    4
                }
                n if n.starts_with("every-extension.") => 10,
                _ => 0,
            };
            assert_eq!(extensions, expected, "{}", path.display());
            checked += 1;
        }
        eprintln!("{version}: {checked} request files read, written back and verified");
        assert!(checked >= 60, "{version}: {checked}");
        let attributes = |name: &str| load(&csr_root(version).join("attributes").join(name));
        assert_eq!(
            attributes("challenge.csr.pem").challenge_password(),
            Some(&AttributeValue::Utf8("correct horse".into()))
        );
        assert_eq!(
            attributes("unstructured.csr.pem").attributes(),
            [RequestAttribute::UnstructuredName(vec![
                AttributeValue::Utf8("Example Unit 7".into())
            ])]
        );
        let both = attributes("both-ext.csr.pem");
        let oids: Vec<_> = both
            .attributes()
            .iter()
            .map(RequestAttribute::oid)
            .collect();
        assert_eq!(
            oids,
            [
                &RequestAttribute::CHALLENGE_PASSWORD,
                &RequestAttribute::UNSTRUCTURED_NAME,
                &RequestAttribute::EXTENSION_REQUEST
            ],
            "DER orders a SET OF by whole encodings: the shorter password sorts first"
        );
        assert_eq!(
            attributes("printable.csr.pem").challenge_password(),
            Some(&AttributeValue::Printable("correct horse".into()))
        );
        assert_eq!(
            attributes("latin.csr.pem").challenge_password(),
            Some(&AttributeValue::Utf8("caf\u{e9} au lait".into()))
        );
        assert!(attributes("empty-subject.csr.der").subject().is_empty());
        assert_eq!(
            attributes("multi-valued.csr.pem").subject().rdns()[1]
                .attributes()
                .len(),
            2
        );
    }
}

fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()))
}

fn scratch(oracle: &Oracle, test: &str, name: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("x509_csr")
        .join(format!("{major}.{minor}.{patch}"))
        .join(test)
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean");
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

fn key_path(set: &str) -> PathBuf {
    vectors_dir()
        .join("oracle/4.1.1/keys")
        .join(set)
        .join("priv.pem")
}

/// `/C=US/O=oxi-ssl/CN=<common_name>`, as `-subj` writes it.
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

#[derive(Clone, Copy)]
struct Signer {
    set: &'static str,
    digest: Option<(Digest, &'static str)>,
    pss: bool,
}

impl Signer {
    fn key(self) -> PrivateKey {
        let path = key_path(self.set);
        PrivateKey::from_pem(&read(&path)).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
    }

    fn label(self) -> String {
        format!("{}{}", self.set, if self.pss { "-signing-PSS" } else { "" })
    }

    fn algorithm(self) -> SignatureAlgorithm {
        if self.pss || self.set == "RSA-PSS" {
            return SignatureAlgorithm::RsaPss(RsaPssParameters {
                digest: Digest::Sha256,
                mgf1_digest: Digest::Sha256,
                salt_length: 32,
            });
        }
        Algorithm::for_key(self.key().algorithm(), self.digest.map(|(d, _)| d))
            .unwrap_or_else(|| panic!("{}: no row", self.label()))
            .into()
    }

    fn deterministic(self) -> bool {
        !(self.pss || self.set == "RSA-PSS")
    }

    fn options(self) -> Vec<String> {
        let mut options = Vec::new();
        if let Some((_, md)) = self.digest {
            options.push(format!("-{md}"));
        }
        if self.set.starts_with("ML-DSA") || self.set.starts_with("SLH-DSA") {
            options.extend(["-sigopt".into(), "deterministic:1".into()]);
        }
        if self.set.starts_with("P-") {
            options.extend(["-sigopt".into(), "nonce-type:1".into()]);
        }
        if self.pss {
            for option in [
                "rsa_padding_mode:pss",
                "rsa_pss_saltlen:32",
                "rsa_mgf1_md:sha256",
            ] {
                options.extend(["-sigopt".into(), option.into()]);
            }
        }
        options
    }

    fn sign(self, builder: &CertificateRequestBuilder) -> CertificateRequest {
        let key = self.key();
        if self.set.starts_with("RSA") {
            builder.sign(&key, self.algorithm(), &mut SystemRng)
        } else {
            builder.sign_deterministic(&key, self.algorithm())
        }
        .unwrap_or_else(|err| panic!("{}: {err}", self.label()))
    }
}

fn signers() -> Vec<Signer> {
    let plain = |set| Signer {
        set,
        digest: None,
        pss: false,
    };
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
    .map(plain)
    .collect();
    for (set, digest, md) in [
        ("P-256", Digest::Sha256, "sha256"),
        ("P-256", Digest::Sha3_256, "sha3-256"),
        ("P-384", Digest::Sha384, "sha384"),
        ("P-521", Digest::Sha512, "sha512"),
        ("RSA-2048", Digest::Sha256, "sha256"),
        ("RSA-2048", Digest::Sha512, "sha512"),
    ] {
        signers.push(Signer {
            set,
            digest: Some((digest, md)),
            pss: false,
        });
    }
    signers.push(Signer {
        set: "RSA-2048",
        digest: Some((Digest::Sha256, "sha256")),
        pss: true,
    });
    signers.push(Signer {
        set: "RSA-PSS",
        digest: Some((Digest::Sha256, "sha256")),
        pss: false,
    });
    signers
}

/// The extensions `-addext` writes, in its order.
fn requested() -> Vec<Extension> {
    vec![
        Extension::from_value(
            false,
            &SubjectAltName(vec![
                GeneralName::DnsName("leaf.example".into()),
                GeneralName::IpAddress(vec![192, 0, 2, 1]),
            ]),
        ),
        Extension::from_value(
            true,
            &KeyUsage::new(KeyUsage::DIGITAL_SIGNATURE).expect("usage"),
        ),
        Extension::from_value(
            false,
            &ExtendedKeyUsage(vec![
                ExtendedKeyUsage::SERVER_AUTH,
                ExtendedKeyUsage::CLIENT_AUTH,
            ]),
        ),
        Extension::from_value(
            true,
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        ),
    ]
}

const ADDEXT: [&str; 8] = [
    "-addext",
    "subjectAltName=DNS:leaf.example,IP:192.0.2.1",
    "-addext",
    "keyUsage=critical,digitalSignature",
    "-addext",
    "extendedKeyUsage=serverAuth,clientAuth",
    "-addext",
    "basicConstraints=critical,CA:FALSE",
];

#[test]
fn oxi_requests_match_the_oracle() {
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP oxi_requests_match_the_oracle: no oracle");
        return;
    }
    for oracle in &all {
        let (mut equal, mut verified) = (0, 0);
        for signer in signers() {
            let label = signer.label();
            let dir = scratch(oracle, "match", &label);
            let key = key_path(signer.set);
            let key = key.to_str().expect("path");
            for with_extensions in [false, true] {
                let mut builder = CertificateRequestBuilder::new(name(&label));
                if with_extensions {
                    builder = builder.extensions(requested()).expect("extensions");
                }
                let ours = signer.sign(&builder);
                let subject = format!("/C=US/O=oxi-ssl/CN={label}");
                let mut args: Vec<String> = [
                    "req",
                    "-new",
                    "-key",
                    key,
                    "-subj",
                    &subject,
                    "-outform",
                    "DER",
                    "-out",
                    "oracle.der",
                ]
                .map(String::from)
                .to_vec();
                args.extend(signer.options());
                if with_extensions {
                    args.extend(ADDEXT.map(String::from));
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let output = run(oracle, &dir, &refs);
                assert!(
                    output.status.success(),
                    "{label}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let theirs = read(&dir.join("oracle.der"));
                let read_back = CertificateRequest::from_der(&theirs).expect("oracle request");
                assert_eq!(read_back.verify_self_signature(), Ok(()), "{label}");
                if signer.deterministic() {
                    assert_eq!(ours.info_der(), read_back.info_der(), "{label}: info");
                    assert_eq!(ours.to_der(), theirs.as_slice(), "{label}");
                    equal += 1;
                } else {
                    assert_eq!(ours.info_der(), read_back.info_der(), "{label}: info");
                }
                fs::write(dir.join("ours.pem"), ours.to_pem()).expect("write");
                let output = run(
                    oracle,
                    &dir,
                    &["req", "-in", "ours.pem", "-verify", "-noout"],
                );
                let text = String::from_utf8_lossy(&output.stdout).into_owned()
                    + &String::from_utf8_lossy(&output.stderr);
                assert!(
                    output.status.success() && text.contains("verify OK"),
                    "{label}: {text}"
                );
                let mut changed = ours.to_der().to_vec();
                let last = changed.len() - 1;
                changed[last] ^= 1;
                let changed = CertificateRequest::from_der(&changed).expect("still DER");
                assert_eq!(
                    changed.verify_self_signature(),
                    Err(Error::InvalidSignature),
                    "{label}"
                );
                fs::write(dir.join("changed.pem"), changed.to_pem()).expect("write");
                let output = run(
                    oracle,
                    &dir,
                    &["req", "-in", "changed.pem", "-verify", "-noout"],
                );
                let text = String::from_utf8_lossy(&output.stdout).into_owned()
                    + &String::from_utf8_lossy(&output.stderr);
                assert!(
                    !text.contains("verify OK"),
                    "{label}: a changed byte verified: {text}"
                );
                verified += 1;
            }
        }
        eprintln!(
            "{}: {verified} oxi-ssl requests verified, {equal} equal to openssl req byte for byte",
            oracle.path.display()
        );
    }
}

#[test]
fn attributes_match_the_oracle() {
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP attributes_match_the_oracle: no oracle");
        return;
    }
    let signer = Signer {
        set: "ED25519",
        digest: None,
        pss: false,
    };
    let subject =
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8("attr".into()))]);
    let ours = signer.sign(
        &CertificateRequestBuilder::new(subject)
            .attribute(RequestAttribute::ChallengePassword(AttributeValue::Utf8(
                "correct horse".into(),
            )))
            .attribute(RequestAttribute::UnstructuredName(vec![
                AttributeValue::Utf8("Example Unit 7".into()),
            ]))
            .extensions(requested())
            .expect("extensions"),
    );
    for oracle in &all {
        let dir = scratch(oracle, "attributes", "both");
        fs::write(
            dir.join("req.cnf"),
            "[req]\ndistinguished_name=dn\nattributes=attrs\nprompt=no\n[dn]\nCN=attr\n[attrs]\nchallengePassword=correct horse\nunstructuredName=Example Unit 7\n",
        )
        .expect("config");
        let key = key_path("ED25519");
        let mut args = vec![
            "req",
            "-new",
            "-config",
            "req.cnf",
            "-key",
            key.to_str().expect("path"),
            "-outform",
            "DER",
            "-out",
            "oracle.der",
        ];
        args.extend(ADDEXT);
        let output = run(oracle, &dir, &args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(ours.to_der(), read(&dir.join("oracle.der")).as_slice());
    }
}

#[test]
fn certificates_from_requests_match_the_oracle() {
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP certificates_from_requests_match_the_oracle: no oracle");
        return;
    }
    let ca_signer = Signer {
        set: "ML-DSA-65",
        digest: None,
        pss: false,
    };
    let requester = Signer {
        set: "ED25519",
        digest: None,
        pss: false,
    };
    let ca_key = ca_signer.key();
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let ca = CertificateBuilder::new(
        1.into(),
        name("ca"),
        validity,
        name("ca"),
        &ca_key.public_key(),
    )
    .extension(Extension::from_value(
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    ))
    .sign_deterministic(&ca_key, ca_signer.algorithm())
    .expect("ca");
    let request = requester.sign(
        &CertificateRequestBuilder::new(name("leaf"))
            .extensions(requested())
            .expect("extensions"),
    );
    let configured = Extension::from_value(
        true,
        &KeyUsage::new(KeyUsage::KEY_ENCIPHERMENT).expect("usage"),
    );
    for (copy, extra) in [
        (None, false),
        (Some(CopyExtensions::Copy), false),
        (Some(CopyExtensions::Copy), true),
    ] {
        let mut builder =
            CertificateBuilder::from_request(2.into(), name("ca"), validity, &request)
                .expect("request");
        if extra {
            builder = builder.extension(configured.clone());
        }
        if let Some(mode) = copy {
            builder = builder.copy_request_extensions(&request, mode);
        }
        let ours: Certificate = builder
            .sign_deterministic(&ca_key, ca_signer.algorithm())
            .expect("sign");
        for oracle in &all {
            let dir = scratch(oracle, "issue", &format!("{copy:?}-{extra}"));
            fs::write(dir.join("ca.pem"), ca.to_pem()).expect("ca");
            fs::write(dir.join("req.pem"), request.to_pem()).expect("req");
            fs::write(
                dir.join("ext.cnf"),
                "[e]\nkeyUsage=critical,keyEncipherment\n",
            )
            .expect("ext");
            let key = key_path(ca_signer.set);
            let mut args = vec![
                "x509",
                "-req",
                "-in",
                "req.pem",
                "-CA",
                "ca.pem",
                "-CAkey",
                key.to_str().expect("path"),
                "-set_serial",
                "2",
                "-not_before",
                "20260101000000Z",
                "-not_after",
                "20360101000000Z",
                "-sigopt",
                "deterministic:1",
                "-outform",
                "DER",
                "-out",
                "oracle.der",
            ];
            if copy.is_some() {
                args.extend(["-copy_extensions", "copy"]);
            }
            if extra {
                args.extend(["-extfile", "ext.cnf", "-extensions", "e"]);
            }
            let output = run(oracle, &dir, &args);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let theirs =
                Certificate::from_der(&read(&dir.join("oracle.der"))).expect("oracle certificate");
            let label = format!("{} {copy:?} {extra}", oracle.path.display());
            assert_eq!(theirs.subject(), ours.subject(), "{label}");
            assert_eq!(
                theirs.subject_public_key_info(),
                ours.subject_public_key_info(),
                "{label}"
            );
            let names = |certificate: &Certificate| {
                certificate
                    .extensions()
                    .iter()
                    .map(|e| e.oid().clone())
                    .collect::<Vec<_>>()
            };
            let ours_names = names(&ours);
            let mut theirs_names = names(&theirs);
            theirs_names.retain(|oid| {
                *oid != oxi_ssl::x509::SubjectKeyIdentifier::OID
                    && *oid != oxi_ssl::x509::AuthorityKeyIdentifier::OID
            });
            assert_eq!(
                ours_names, theirs_names,
                "{label}: extensions beyond the key identifiers"
            );
            if theirs.extensions().len() == ours.extensions().len() {
                assert_eq!(ours.to_der(), theirs.to_der(), "{label}");
            }
        }
    }
    let mut forged = request.to_der().to_vec();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let forged = CertificateRequest::from_der(&forged).expect("DER");
    assert_eq!(
        CertificateBuilder::from_request(3.into(), name("ca"), validity, &forged).map(|_| ()),
        Err(Error::InvalidSignature)
    );
}

/// Deterministic changes: every truncation, and for each position a few
/// byte values, of every fixture request.
#[test]
fn truncations_and_changes_never_panic() {
    let mut inputs = 0usize;
    let mut accepted = 0usize;
    for path in fixture_files("4.1.1")
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "der"))
    {
        let der = read(&path);
        let mut check = |bytes: &[u8]| {
            inputs += 1;
            if let Ok(request) = CertificateRequest::from_der(bytes) {
                accepted += 1;
                assert_eq!(request.to_der(), bytes);
                let _ = request.verify_self_signature();
                let _ = request.public_key();
                let _ = request.requested_extensions();
                let again = CertificateRequest::from_der(request.to_der()).expect("again");
                assert_eq!(again, request);
            }
        };
        for length in 0..der.len() {
            check(&der[..length]);
        }
        let step = (der.len() / 400).max(1);
        for at in (0..der.len()).step_by(step) {
            for value in [0x00, 0x01, 0x7f, 0x80, 0xff, der[at] ^ 0x01] {
                let mut changed = der.clone();
                changed[at] = value;
                check(&changed);
            }
        }
    }
    eprintln!("{inputs} changed requests, {accepted} read, none panicked");
    assert!(inputs > 10_000);
}
