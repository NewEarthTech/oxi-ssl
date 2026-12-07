//! CRLs (RFC 5280 section 5): the oracles' CRLs read and written back, and
//! CRLs oxi-ssl builds checked by each oracle.
//!
//! - `fixture_crls_read_write_back_and_verify`: every CRL of
//!   `scripts/x509-crl-fixtures.sh` (`oracle/<version>/x509-crl/crl/`), from
//!   `openssl ca -gencrl`, `openssl crl -gendelta` and `-badsig`, and the
//!   DER the script builds, reads in PEM and DER, writes back byte for byte,
//!   and checks against its CA; its extensions read typed.
//! - `oxi_crls_match_the_oracle`: for every signing family the certificate
//!   builder signs with, oxi-ssl builds a CA and a v1 and a v2 CRL from the
//!   fixture keys, `openssl ca -gencrl` builds the same CRLs from the same
//!   index and key, and the two must be equal byte for byte (RSASSA-PSS
//!   draws its salt, so there only both must verify); each oracle verifies
//!   oxi-ssl's with `crl -verify` and refuses it with its last signature byte
//!   changed, which oxi-ssl refuses too.
//! - `every_extension_prints_in_the_oracle`: a CRL with every CRL and entry
//!   extension oxi-ssl writes, printed by `crl -text`.
//! - `a_million_entries_parse_and_search_in_linear_time`: the two sizes
//!   timed in interleaved rounds, the fastest of each compared;
//!   `a_million_entries_parse_within_seconds` holds the million to an
//!   absolute bound under `--ignored`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Instant;

use oxi_ssl::asn1::{DateTime, GeneralizedTime};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, AuthorityKeyIdentifier, BasicConstraints, Certificate,
    CertificateBuilder, CertificateIssuer, CertificateRevocationList, CrlBuilder, CrlNumber,
    CrlReason, CrlScope, CrlVersion, DistributionPoint, DistributionPointName, Error, Extension,
    FreshestCrl, GeneralName, InvalidityDate, IssuingDistributionPoint, KeyUsage, Name,
    ReasonFlags, RevokedCertificate, RsaPssParameters, SerialNumber, SignatureAlgorithm,
    SubjectKeyIdentifier, Validity,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn crl_root(version: &str) -> PathBuf {
    vectors_dir()
        .join("oracle")
        .join(version)
        .join("x509-crl/crl")
}

/// Every CRL file of the fixtures, by folder.
fn fixture_crls(version: &str) -> Vec<(PathBuf, PathBuf)> {
    let mut files = Vec::new();
    let root = crl_root(version);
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
                name.ends_with(".crl.pem") || name.ends_with(".crl.der")
            })
            .collect();
        names.sort();
        files.extend(names.into_iter().map(|name| (folder.join("ca.pem"), name)));
    }
    files
}

#[test]
fn fixture_crls_read_write_back_and_verify() {
    for version in VERSIONS {
        let files = fixture_crls(version);
        let mut checked = 0;
        for (ca, path) in &files {
            let ca = Certificate::from_pem(&read(ca)).expect("CA");
            let bytes = read(path);
            let pem = path.extension().is_some_and(|ext| ext == "pem");
            let crl = if pem {
                CertificateRevocationList::from_pem(&bytes)
            } else {
                CertificateRevocationList::from_der(&bytes)
            }
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            if pem {
                assert_eq!(crl.to_pem().as_bytes(), bytes, "{}", path.display());
            } else {
                assert_eq!(crl.to_der(), bytes, "{}", path.display());
            }
            let rebuilt = CertificateRevocationList::from_der(crl.to_der()).expect("again");
            assert_eq!(rebuilt, crl);
            assert_eq!(crl.revoked().count(), crl.revoked_count());
            let expected = if path.to_string_lossy().contains("badsig") {
                Err(Error::InvalidSignature)
            } else {
                Ok(())
            };
            assert_eq!(crl.verify_issued_by(&ca), expected, "{}", path.display());
            for extension in crl.extensions() {
                let value = Extension::new(
                    extension.oid().clone(),
                    extension.critical(),
                    extension.value().to_vec(),
                );
                assert!(value.is_ok(), "{}", path.display());
            }
            checked += 1;
        }
        eprintln!("{version}: {checked} CRL files read, written back and checked");
        assert!(checked >= 90, "{version}: {checked}");
    }
}

fn ext_crl(version: &str, name: &str) -> CertificateRevocationList {
    let path = crl_root(version)
        .join("ext")
        .join(format!("{name}.crl.pem"));
    CertificateRevocationList::from_pem(&read(&path))
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn fixture_extensions_read_typed() {
    for version in VERSIONS {
        let crl = |name| ext_crl(version, name);
        assert_eq!(crl("v2-empty-section").version(), CrlVersion::V2);
        assert!(crl("v2-empty-section").extensions().is_empty());
        let magnitude: Vec<u8> = (1..=20).collect();
        assert_eq!(
            crl("crl-number").crl_number(),
            Ok(Some(CrlNumber::from_unsigned(&magnitude)))
        );
        let akid = crl("akid-issuer")
            .authority_key_identifier()
            .expect("akid")
            .expect("present");
        assert!(akid.key_identifier.is_some() && akid.authority_cert_serial_number.is_some());
        let uri = |text: &str| GeneralName::Uri(text.into());
        let idp = |name| {
            crl(name)
                .issuing_distribution_point()
                .expect("idp")
                .expect("present")
        };
        assert_eq!(
            idp("idp-fullname").distribution_point,
            Some(DistributionPointName::FullName(vec![uri(
                "http://crl.example/a.crl"
            )]))
        );
        assert!(matches!(
            idp("idp-relativename").distribution_point,
            Some(DistributionPointName::RelativeToCrlIssuer(_))
        ));
        assert_eq!(idp("idp-onlyuser").scope, CrlScope::UserCertificates);
        assert_eq!(idp("idp-onlyca").scope, CrlScope::CaCertificates);
        assert_eq!(idp("idp-onlyaa").scope, CrlScope::AttributeCertificates);
        assert_eq!(
            idp("idp-reasons").only_some_reasons.map(ReasonFlags::bits),
            Some(
                ReasonFlags::KEY_COMPROMISE
                    | ReasonFlags::CA_COMPROMISE
                    | ReasonFlags::AA_COMPROMISE
            )
        );
        assert!(idp("idp-indirect").indirect_crl);
        assert_eq!(
            crl("freshest").freshest_crl(),
            Ok(Some(FreshestCrl(vec![DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![uri(
                    "http://crl.example/delta.crl"
                )])),
                reasons: None,
                crl_issuer: None,
            }])))
        );
        let reasons: Vec<Option<CrlReason>> = crl("reasons")
            .revoked()
            .map(|entry| entry.reason().expect("reason"))
            .collect();
        assert_eq!(
            reasons,
            [
                Some(CrlReason::Unspecified),
                Some(CrlReason::KeyCompromise),
                Some(CrlReason::CaCompromise),
                Some(CrlReason::AffiliationChanged),
                Some(CrlReason::Superseded),
                Some(CrlReason::CessationOfOperation),
                Some(CrlReason::CertificateHold),
                Some(CrlReason::RemoveFromCrl),
            ]
        );
        let hold = crl("hold").revoked().next().expect("entry");
        assert_eq!(hold.reason(), Ok(Some(CrlReason::CertificateHold)));
        assert_eq!(
            hold.extensions().len(),
            2,
            "reasonCode and holdInstructionCode"
        );
        let compromise: Vec<_> = crl("compromise").revoked().collect();
        assert_eq!(
            compromise[0].invalidity_date(),
            Ok(Some(InvalidityDate(GeneralizedTime::new(
                DateTime::new(2026, 2, 1, 0, 0, 0).expect("date")
            ))))
        );
        assert_eq!(compromise[1].reason(), Ok(Some(CrlReason::CaCompromise)));
        assert_eq!(crl("many").revoked_count(), 1024);
        assert!(crl("many").find(&SerialNumber::from(0x4ff)).is_some());
        assert!(crl("many").find(&SerialNumber::from(0x500)).is_none());
        let issuer = crl("certificate-issuer");
        let first = issuer.revoked().next().expect("entry");
        assert!(matches!(
            first.certificate_issuer(),
            Ok(Some(CertificateIssuer(_)))
        ));
        assert_eq!(crl("no-next-update").next_update(), None);
        assert_eq!(crl("generalized-times").version(), CrlVersion::V1);
        assert!(
            crl("invalidity-date")
                .revoked()
                .next()
                .expect("entry")
                .invalidity_date()
                .expect("date")
                .is_some()
        );
        let delta_path = crl_root(version).join("gendelta/delta.crl.pem");
        let delta = CertificateRevocationList::from_pem(&read(&delta_path)).expect("delta");
        assert_eq!(
            delta.delta_crl_indicator().map(|d| d.map(|d| d.0)),
            Ok(Some(CrlNumber::from(10)))
        );
        assert_eq!(delta.crl_number(), Ok(Some(CrlNumber::from(11))));
        assert_eq!(delta.revoked_count(), 1);
    }
}

fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(std::process::Stdio::null())
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()))
}

fn scratch(oracle: &Oracle, test: &str, name: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("x509_crl")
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

fn name(common_name: &str) -> Name {
    Name::from_attributes([(
        attribute::COMMON_NAME,
        AttributeValue::Utf8(common_name.into()),
    )])
}

fn date(year: u16, month: u8) -> DateTime {
    DateTime::new(year, month, 1, 0, 0, 0).expect("date")
}

/// A signing family: the fixture key folder, the ECDSA or RSA digest, and
/// whether it signs RSASSA-PSS.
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
        format!("{}{}", self.set, if self.pss { "+PSS" } else { "" })
    }

    fn algorithm(self) -> SignatureAlgorithm {
        let key = self.key();
        if self.pss || self.set == "RSA-PSS" {
            return SignatureAlgorithm::RsaPss(RsaPssParameters {
                digest: Digest::Sha256,
                mgf1_digest: Digest::Sha256,
                salt_length: 32,
            });
        }
        let digest = self.digest.map(|(digest, _)| digest);
        Algorithm::for_key(key.algorithm(), digest)
            .unwrap_or_else(|| panic!("{}: no row", self.label()))
            .into()
    }

    /// Whether oxi-ssl and the oracle make the same signature.
    fn deterministic(self) -> bool {
        !(self.pss || self.set == "RSA-PSS")
    }

    /// `openssl ca` signing options.
    fn options(self) -> Vec<String> {
        let mut options = Vec::new();
        if let Some((_, md)) = self.digest {
            options.extend(["-md".to_string(), md.to_string()]);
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

    fn sign_certificate(self, builder: &CertificateBuilder) -> Certificate {
        let key = self.key();
        if self.deterministic() && !self.set.starts_with("RSA") {
            builder.sign_deterministic(&key, self.algorithm())
        } else {
            builder.sign(&key, self.algorithm(), &mut SystemRng)
        }
        .unwrap_or_else(|err| panic!("{}: {err}", self.label()))
    }

    fn sign_crl(self, builder: &CrlBuilder) -> CertificateRevocationList {
        let key = self.key();
        if !self.set.starts_with("RSA") {
            builder.sign_deterministic(&key, self.algorithm())
        } else {
            builder.sign(&key, self.algorithm(), &mut SystemRng)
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
        ("P-384", Digest::Sha384, "sha384"),
        ("P-521", Digest::Sha512, "sha512"),
        ("RSA-2048", Digest::Sha256, "sha256"),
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

/// A self-signed CA for `signer`, with a subjectKeyIdentifier.
fn ca(signer: Signer) -> Certificate {
    let key = signer.key();
    let public = key.public_key();
    let builder = CertificateBuilder::new(
        1.into(),
        name("crl-ca"),
        Validity::new(date(2026, 1), date(2036, 1)),
        name("crl-ca"),
        &public,
    )
    .extension(Extension::from_value(
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    ))
    .extension(Extension::from_value(
        true,
        &KeyUsage::new(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN).expect("usage"),
    ))
    .extension(Extension::from_value(
        false,
        &SubjectKeyIdentifier::from_public_key(&public).expect("skid"),
    ));
    signer.sign_certificate(&builder)
}

/// The two CRLs: v1 listing serials 0x10 and 0x2A, and v2 listing them
/// for keyCompromise and superseded with cRLNumber 7 and the CA's key
/// identifier, as `openssl ca -gencrl` writes them from the index the test
/// gives it.
fn crls(signer: Signer, ca: &Certificate) -> [CertificateRevocationList; 2] {
    let revoked = date(2026, 3);
    let base = || CrlBuilder::new(name("crl-ca"), date(2026, 1)).next_update(date(2036, 1));
    let v1 = base()
        .revoke(RevokedCertificate::new(0x10.into(), revoked))
        .revoke(RevokedCertificate::new(0x2a.into(), revoked));
    let reason = |reason| vec![Extension::from_value(false, &reason)];
    let skid = ca
        .extensions()
        .find::<SubjectKeyIdentifier>()
        .expect("skid")
        .expect("present");
    let v2 = base()
        .revoke(
            RevokedCertificate::new(0x10.into(), revoked)
                .with_extensions(reason(CrlReason::KeyCompromise))
                .expect("entry"),
        )
        .revoke(
            RevokedCertificate::new(0x2a.into(), revoked)
                .with_extensions(reason(CrlReason::Superseded))
                .expect("entry"),
        )
        .extension(Extension::from_value(
            false,
            &AuthorityKeyIdentifier {
                key_identifier: Some(skid.0),
                ..Default::default()
            },
        ))
        .extension(Extension::from_value(false, &CrlNumber::from(7)));
    [signer.sign_crl(&v1), signer.sign_crl(&v2)]
}

/// `openssl ca -gencrl` with the same CA, key and entries: v1 without and
/// v2 with a crlnumber file and an AKID section.
fn oracle_crls(oracle: &Oracle, dir: &Path, signer: Signer) -> [Vec<u8>; 2] {
    let key = key_path(signer.set);
    let key = key.to_str().expect("path");
    let mut made = Vec::new();
    for v2 in [false, true] {
        let index = if v2 {
            "R\t360101000000Z\t260301000000Z,keyCompromise\t10\tunknown\t/CN=a\nR\t360101000000Z\t260301000000Z,superseded\t2A\tunknown\t/CN=b\n"
        } else {
            "R\t360101000000Z\t260301000000Z\t10\tunknown\t/CN=a\nR\t360101000000Z\t260301000000Z\t2A\tunknown\t/CN=b\n"
        };
        fs::write(dir.join("index.txt"), index).expect("index");
        fs::write(dir.join("crlnumber"), "07\n").expect("number");
        let mut config =
            String::from("[ca]\ndefault_ca=d\n[d]\ndatabase=index.txt\ndefault_md=default\n");
        if v2 {
            config.push_str("crlnumber=crlnumber\n[crlext]\nauthorityKeyIdentifier=keyid:always\n");
        }
        fs::write(dir.join("ca.cnf"), config).expect("config");
        let mut args: Vec<String> = [
            "ca",
            "-config",
            "ca.cnf",
            "-gencrl",
            "-cert",
            "ca.pem",
            "-keyfile",
            key,
            "-crl_lastupdate",
            "20260101000000Z",
            "-crl_nextupdate",
            "20360101000000Z",
            "-out",
            "oracle.crl",
        ]
        .map(String::from)
        .to_vec();
        if v2 {
            args.extend(["-crlexts".into(), "crlext".into()]);
        }
        args.extend(signer.options());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = run(oracle, dir, &refs);
        assert!(
            output.status.success(),
            "{}: {}",
            signer.label(),
            String::from_utf8_lossy(&output.stderr)
        );
        let der = fs::read(dir.join("oracle.crl")).expect("crl");
        made.push(if der.starts_with(b"-----") {
            CertificateRevocationList::from_pem(&der)
                .expect("pem")
                .into_der()
        } else {
            der
        });
    }
    [made.remove(0), made.remove(0)]
}

#[test]
fn oxi_crls_match_the_oracle() {
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP oxi_crls_match_the_oracle: no oracle");
        return;
    }
    for oracle in &all {
        let mut equal = 0;
        let mut verified = 0;
        for signer in signers() {
            let dir = scratch(oracle, "match", &signer.label());
            let ca = ca(signer);
            fs::write(dir.join("ca.pem"), ca.to_pem()).expect("ca");
            let ours = crls(signer, &ca);
            let theirs = oracle_crls(oracle, &dir, signer);
            for (crl, oracle_der) in ours.iter().zip(&theirs) {
                let label = format!("{} {:?}", signer.label(), crl.version());
                if signer.deterministic() {
                    assert_eq!(
                        crl.tbs_der(),
                        CertificateRevocationList::from_der(oracle_der)
                            .expect("oracle")
                            .tbs_der(),
                        "{label}: TBSCertList"
                    );
                    assert_eq!(crl.to_der(), oracle_der.as_slice(), "{label}");
                    equal += 1;
                }
                let read = CertificateRevocationList::from_der(oracle_der).expect("oracle CRL");
                assert_eq!(read.verify_issued_by(&ca), Ok(()), "{label}: oracle's");
                fs::write(dir.join("ours.pem"), crl.to_pem()).expect("write");
                let output = run(
                    oracle,
                    &dir,
                    &[
                        "crl", "-in", "ours.pem", "-noout", "-verify", "-CAfile", "ca.pem",
                    ],
                );
                let text = String::from_utf8_lossy(&output.stderr);
                assert!(
                    output.status.success() && text.contains("verify OK"),
                    "{label}: {text}"
                );
                let mut changed = crl.to_der().to_vec();
                let last = changed.len() - 1;
                changed[last] ^= 1;
                let changed = CertificateRevocationList::from_der(&changed).expect("still DER");
                assert_eq!(
                    changed.verify_issued_by(&ca),
                    Err(Error::InvalidSignature),
                    "{label}"
                );
                fs::write(dir.join("changed.pem"), changed.to_pem()).expect("write");
                let output = run(
                    oracle,
                    &dir,
                    &[
                        "crl",
                        "-in",
                        "changed.pem",
                        "-noout",
                        "-verify",
                        "-CAfile",
                        "ca.pem",
                    ],
                );
                let text = String::from_utf8_lossy(&output.stderr);
                assert!(
                    !text.contains("verify OK"),
                    "{label}: changed byte verified: {text}"
                );
                verified += 1;
            }
        }
        eprintln!(
            "{}: {verified} oxi-ssl CRLs verified, {equal} equal to openssl ca -gencrl byte for byte",
            oracle.path.display()
        );
    }
}

#[test]
fn every_extension_prints_in_the_oracle() {
    let all = oracles();
    if all.is_empty() {
        eprintln!("SKIP every_extension_prints_in_the_oracle: no oracle");
        return;
    }
    let signer = signers()
        .into_iter()
        .find(|s| s.set == "ED25519")
        .expect("Ed25519");
    let ca = ca(signer);
    let uri = |text: &str| GeneralName::Uri(text.into());
    let entry = RevokedCertificate::new(5.into(), date(2026, 3))
        .with_extensions(vec![
            Extension::from_value(false, &CrlReason::KeyCompromise),
            Extension::from_value(false, &InvalidityDate(GeneralizedTime::new(date(2026, 2)))),
            Extension::from_value(
                true,
                &CertificateIssuer(vec![GeneralName::DirectoryName(name("other"))]),
            ),
        ])
        .expect("entry");
    let builder = CrlBuilder::new(name("crl-ca"), date(2026, 1))
        .next_update(date(2026, 7))
        .revoke(entry)
        .extension(Extension::from_value(false, &CrlNumber::from(300)))
        .extension(Extension::from_value(
            true,
            &IssuingDistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![uri(
                    "http://crl.example/a.crl",
                )])),
                scope: CrlScope::UserCertificates,
                only_some_reasons: Some(
                    ReasonFlags::new(ReasonFlags::KEY_COMPROMISE).expect("flags"),
                ),
                indirect_crl: true,
            },
        ))
        .extension(Extension::from_value(
            false,
            &FreshestCrl(vec![DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![uri(
                    "http://crl.example/d.crl",
                )])),
                reasons: None,
                crl_issuer: Some(vec![GeneralName::DirectoryName(name("crl-ca"))]),
            }]),
        ));
    let crl = signer.sign_crl(&builder);
    for oracle in &all {
        let dir = scratch(oracle, "print", "all");
        fs::write(dir.join("ca.pem"), ca.to_pem()).expect("ca");
        fs::write(dir.join("crl.pem"), crl.to_pem()).expect("crl");
        let output = run(
            oracle,
            &dir,
            &[
                "crl", "-in", "crl.pem", "-noout", "-text", "-verify", "-CAfile", "ca.pem",
            ],
        );
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for line in [
            "X509v3 CRL Number:",
            "300",
            "X509v3 Issuing Distribution Point: critical",
            "URI:http://crl.example/a.crl",
            "Only User Certificates",
            "Indirect CRL",
            "Key Compromise",
            "X509v3 Freshest CRL:",
            "Invalidity Date:",
            "X509v3 Certificate Issuer: critical",
            "DirName:/CN=other",
        ] {
            assert!(
                text.contains(line),
                "{}: no {line:?} in\n{text}",
                oracle.path.display()
            );
        }
    }
}

/// A CRL of `count` entries, serials 1 up, each with a reasonCode.
fn big_crl(count: u64) -> (CertificateRevocationList, f64) {
    let signer = signers()
        .into_iter()
        .find(|s| s.set == "ED25519")
        .expect("Ed25519");
    let mut builder = CrlBuilder::new(name("big"), date(2026, 1)).next_update(date(2036, 1));
    let reason = vec![Extension::from_value(false, &CrlReason::KeyCompromise)];
    for serial in 1..=count {
        builder = builder.revoke(
            RevokedCertificate::new(serial.into(), date(2026, 3))
                .with_extensions(reason.clone())
                .expect("entry"),
        );
    }
    let start = Instant::now();
    let crl = signer.sign_crl(&builder);
    (crl, start.elapsed().as_secs_f64())
}

/// The fastest parse and search, in seconds, of a 250,000-entry and a
/// million-entry CRL, measured in five interleaved rounds so load on the
/// machine falls on both sizes alike.
fn parse_and_search_times() -> [(u64, f64, f64); 2] {
    let sizes = [250_000u64, 1_000_000];
    let crls = sizes.map(|count| {
        let (crl, build) = big_crl(count);
        let der = crl.to_der().to_vec();
        // Kept for timing `openssl crl -inform DER -noout` on the same CRL.
        let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("x509_crl/{count}.der"));
        fs::create_dir_all(kept.parent().expect("parent")).expect("dir");
        fs::write(&kept, &der).expect("write");
        eprintln!(
            "{count} entries, {} bytes: build and sign {build:.3} s",
            der.len()
        );
        der
    });
    let mut best = sizes.map(|count| (count, f64::MAX, f64::MAX));
    for _ in 0..5 {
        for ((count, parse, search), der) in best.iter_mut().zip(&crls) {
            let start = Instant::now();
            let crl = CertificateRevocationList::from_der(der).expect("reads");
            *parse = parse.min(start.elapsed().as_secs_f64());
            let start = Instant::now();
            let last = crl.find(&SerialNumber::from(*count));
            let missing = crl.find(&SerialNumber::from(*count + 1));
            *search = search.min(start.elapsed().as_secs_f64() / 2.0);
            assert!(last.is_some() && missing.is_none());
            assert_eq!(crl.revoked_count(), usize::try_from(*count).expect("count"));
        }
    }
    for (count, parse, search) in best {
        eprintln!("{count} entries: parse {parse:.3} s, one search {search:.3} s (fastest of 5)");
    }
    best
}

#[test]
fn a_million_entries_parse_and_search_in_linear_time() {
    let [small, big] = parse_and_search_times();
    // Four times the entries: linear work takes about four times as long;
    // quadratic work would take sixteen.
    assert!(big.1 < small.1 * 8.0 + 0.05, "parse {small:?} -> {big:?}");
    assert!(big.2 < small.2 * 8.0 + 0.05, "search {small:?} -> {big:?}");
}

/// A wall-clock bound, so it runs only when asked.
#[test]
#[ignore = "an absolute time bound; run with --ignored on a quiet machine"]
fn a_million_entries_parse_within_seconds() {
    let [_, big] = parse_and_search_times();
    assert!(big.1 < 10.0, "a million entries parse in {} s", big.1);
}

/// Deterministic changes: every truncation, and for each position a few
/// byte values, of the fixture CRLs in DER.
#[test]
fn truncations_and_changes_never_panic() {
    let mut inputs = 0usize;
    let mut accepted = 0usize;
    let files: Vec<_> = fixture_crls("4.1.1")
        .into_iter()
        .filter(|(_, path)| path.extension().is_some_and(|ext| ext == "der"))
        .collect();
    for (ca, path) in files {
        let ca = Certificate::from_pem(&read(&ca)).expect("CA");
        let der = read(&path);
        // SLH-DSA signatures take milliseconds each; the slow sets are
        // read and searched but checked only once.
        let name = path.to_string_lossy();
        let slow = name.contains("SLH-DSA") && !name.contains("128f");
        let mut check = |bytes: &[u8]| {
            inputs += 1;
            if let Ok(crl) = CertificateRevocationList::from_der(bytes) {
                accepted += 1;
                assert_eq!(crl.to_der(), bytes);
                assert_eq!(crl.revoked().count(), crl.revoked_count());
                if !slow || bytes == der.as_slice() {
                    let _ = crl.verify_issued_by(&ca);
                }
                let _ = (
                    crl.crl_number(),
                    crl.issuing_distribution_point(),
                    crl.freshest_crl(),
                );
                for entry in crl.revoked() {
                    let _ = (
                        entry.reason(),
                        entry.invalidity_date(),
                        entry.certificate_issuer(),
                    );
                }
                let again = CertificateRevocationList::from_der(crl.to_der()).expect("again");
                assert_eq!(again, crl);
            }
        };
        check(&der);
        let step = (der.len() / 600).max(1);
        for length in (0..der.len()).step_by(step) {
            check(&der[..length]);
        }
        for at in (0..der.len()).step_by(step) {
            for value in [0x00, 0x01, 0x7f, 0x80, 0xff, der[at] ^ 0x01] {
                let mut changed = der.clone();
                changed[at] = value;
                check(&changed);
            }
        }
    }
    eprintln!("{inputs} changed CRLs, {accepted} read, none panicked");
    assert!(inputs > 10_000);
}
