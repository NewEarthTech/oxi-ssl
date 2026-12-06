//! CMS and PKCS #7 messages both oracles wrote (`scripts/cms-fixtures.sh`,
//! `oracle/<version>/cms/`): every one reads and writes back byte for byte,
//! has the shape the options that made it ask for, and the forms oxi-ssl
//! builds without a signature (certs-only, data, DigestedData,
//! EncryptedData) equal the oracle's bytes.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::cms::{
    CertificateIdentifier, Content, ContentInfo, DigestedData, EncryptedContentInfo, EncryptedData,
    RecipientInfo, SignedData, default_digest, oid,
};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::x509::{Certificate, CertificateRevocationList, NameFlags};
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

fn cms_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("cms")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Every message file under `dir`, relative to it with `/` between its
/// parts on every platform, sorted.
fn messages(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for top in ["sign", "smime", "pkcs7", "other", "crafted"] {
        walk(&dir.join(top), &mut found);
    }
    let mut names: Vec<String> = found
        .into_iter()
        .filter(|path| {
            matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("der" | "pem")
            )
        })
        .map(|path| {
            path.strip_prefix(dir)
                .expect("under dir")
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect();
    names.sort();
    names
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Reads a message file: DER, or PEM when it ends in `.pem`.
fn parse(dir: &Path, name: &str) -> ContentInfo {
    let bytes = read(&dir.join(name));
    let message = if name.ends_with(".pem") {
        ContentInfo::from_pem(&bytes)
    } else {
        ContentInfo::from_ber(&bytes)
    };
    message.unwrap_or_else(|error| panic!("{name}: {error}"))
}

fn certificate(dir: &Path, name: &str) -> Certificate {
    Certificate::from_pem(&read(&dir.join("certs").join(format!("{name}.pem")))).expect(name)
}

#[test]
fn every_message_reads_and_writes_back_byte_for_byte() {
    for version in VERSIONS {
        let dir = cms_dir(version);
        let names = messages(&dir);
        assert!(
            names.len() > 100,
            "{version}: only {} messages",
            names.len()
        );
        for name in &names {
            let bytes = read(&dir.join(name));
            let message = parse(&dir, name);
            if name.ends_with(".pem") {
                let label = if name.starts_with("smime/") || name.starts_with("pkcs7/") {
                    oxi_ssl::cms::PKCS7_PEM_LABEL
                } else {
                    oxi_ssl::cms::CMS_PEM_LABEL
                };
                assert_eq!(message.to_pem(label).as_bytes(), bytes, "{version} {name}");
            } else {
                assert_eq!(message.to_ber(), bytes, "{version} {name}");
            }
        }
        eprintln!("{version}: {} messages read and written back", names.len());
    }
}

/// The family a `sign/` or `smime/` message was signed with.
fn family(name: &str) -> &str {
    name.split('/').nth(1).unwrap_or_default()
}

fn signed(message: &ContentInfo, name: &str) -> SignedData {
    message
        .signed_data()
        .unwrap_or_else(|| panic!("{name}: not SignedData"))
        .clone()
}

#[test]
fn signed_messages_have_the_shape_their_options_ask_for() {
    let mut checked = 0;
    for version in VERSIONS {
        let dir = cms_dir(version);
        let content = read(&dir.join("inputs/msg.txt"));
        let big = read(&dir.join("inputs/big.txt"));
        for name in messages(&dir) {
            if !(name.starts_with("sign/") || name.starts_with("smime/")) {
                continue;
            }
            let message = parse(&dir, &name);
            assert_eq!(message.content_type(), oid::SIGNED_DATA, "{name}");
            let signed = signed(&message, &name);
            let variant = name.rsplit('/').next().unwrap_or_default();
            let expected_signers = if name.starts_with("sign/multi/") {
                4
            } else {
                1
            };
            assert_eq!(signed.signer_infos().len(), expected_signers, "{name}");
            let carried = signed.encapsulated_content().content();
            if variant.starts_with("detached") {
                assert_eq!(carried, None, "{name}");
            } else if variant == "stream.der" {
                assert_eq!(carried, Some(big.as_slice()), "{name}");
            } else if variant != "econtent-type.der" {
                assert_eq!(carried, Some(content.as_slice()), "{name}");
            }
            let signer = &signed.signer_infos()[0];
            let attributes = signer.signed_attributes();
            assert_eq!(attributes.is_none(), variant.contains("noattr"), "{name}");
            if variant == "plain.der" {
                let types: Vec<_> = attributes
                    .expect("attributes")
                    .iter()
                    .map(|a| a.oid().clone())
                    .collect();
                assert_eq!(types, [oid::CONTENT_TYPE, oid::MESSAGE_DIGEST], "{name}");
            }
            let by_key_id = matches!(signer.sid(), CertificateIdentifier::SubjectKeyIdentifier(_));
            assert_eq!(by_key_id, variant == "keyid.der", "{name}");
            assert_eq!(signer.version(), if by_key_id { 3 } else { 1 }, "{name}");
            let certificates = signed.certificates().count();
            if variant == "nocerts.der" {
                assert_eq!(certificates, 0, "{name}");
            } else if name.contains("econtent-type") || name.contains("cades-sha512") {
                assert_eq!(certificates, 1, "{name}");
            } else {
                assert!(certificates >= 2, "{name}: {certificates} certificates");
            }
            if !name.starts_with("sign/multi/") {
                check_signer(&dir, &name, &signed, version);
            }
            checked += 1;
        }
    }
    eprintln!("{checked} signed messages checked");
}

/// The signer names its certificate, uses the digest it was asked for or
/// the key's default, and its attributes hold the content's digest.
fn check_signer(dir: &Path, name: &str, signed: &SignedData, version: &str) {
    let family = family(name);
    let cert_name = match family {
        "RSA+PSS" => "RSA",
        "P-256" if name.ends_with("tls.der") => "tls",
        other => other,
    };
    let certificate = certificate(dir, cert_name);
    let signer = &signed.signer_infos()[0];
    assert!(signer.sid().matches(&certificate), "{name}");
    let digest = signer.digest_algorithm().digest().expect("a known digest");
    let key = certificate.public_key().expect("key").algorithm();
    let named = name.ends_with("sha384.der") || name.ends_with("sha512.der");
    let expected = match family {
        _ if name.ends_with("sha384.der") => Digest::Sha384,
        _ if name.ends_with("sha512.der") => Digest::Sha512,
        "ED448" => Digest::Shake256,
        _ => default_digest(key, signer.signed_attributes().is_some()).expect("a default digest"),
    };
    if version == "4.1.1" || !named {
        assert_eq!(digest, expected, "{name}");
    }
    assert!(
        signed
            .digest_algorithms()
            .contains(signer.digest_algorithm()),
        "{name}"
    );
    if let Some(attributes) = signer.signed_attributes() {
        let content = signed
            .encapsulated_content()
            .content()
            .map(<[u8]>::to_vec)
            .unwrap_or_else(|| read(&dir.join("inputs/msg.txt")));
        let mut hasher = oxi_ssl::hash::Hasher::new(digest);
        hasher.update(&content);
        let mut out = vec![0; digest.output_len()];
        if digest.is_xof() {
            hasher.finalize_xof_into(&mut out).expect("xof");
        } else {
            hasher.finalize_into(&mut out).expect("digest");
        }
        assert_eq!(attributes.message_digest(), Some(out.as_slice()), "{name}");
        assert_eq!(
            attributes.content_type(),
            Some(signed.encapsulated_content().content_type().clone()),
            "{name}"
        );
        if name.contains("cades") {
            let value = attributes
                .signing_certificate()
                .expect("parses")
                .expect("present");
            assert!(value.certs[0].matches(&certificate), "{name}");
        }
    }
}

#[test]
fn a_streamed_message_rewrites_to_what_cmsout_writes() {
    for version in VERSIONS {
        let dir = cms_dir(version);
        let stream = parse(&dir, "sign/ED25519/stream.der");
        assert_eq!(stream.to_ber().get(1), Some(&0x80), "{version}: indefinite");
        let cmsout = read(&dir.join("pkcs7/stream-cmsout.der"));
        assert_eq!(stream.to_der().expect("DER"), cmsout, "{version}");
    }
}

fn crl(dir: &Path) -> CertificateRevocationList {
    CertificateRevocationList::from_pem(&read(&dir.join("certs/crl.pem"))).expect("crl")
}

#[test]
fn certs_only_messages_equal_crl2pkcs7() {
    for version in VERSIONS {
        let dir = cms_dir(version);
        let ca = certificate(&dir, "ca");
        let int = certificate(&dir, "int");
        let cases: [(&str, Vec<Certificate>, Vec<CertificateRevocationList>); 4] = [
            ("pkcs7/certs.der", vec![ca.clone(), int], vec![]),
            ("pkcs7/certs-crl.der", vec![ca.clone()], vec![crl(&dir)]),
            ("pkcs7/crl.der", vec![], vec![crl(&dir)]),
            ("pkcs7/empty.der", vec![], vec![]),
        ];
        for (name, certificates, crls) in cases {
            let built = ContentInfo::certificates_only(&certificates, &crls).expect("built");
            let file = read(&dir.join(name));
            assert_eq!(built.to_ber(), file, "{version} {name}");
            let read_back = parse(&dir, name);
            let signed = signed(&read_back, name);
            assert!(signed.signer_infos().is_empty(), "{name}");
            assert_eq!(
                signed.certificates().cloned().collect::<Vec<_>>(),
                certificates,
                "{name}"
            );
            assert_eq!(signed.crls().cloned().collect::<Vec<_>>(), crls, "{name}");
        }
    }
}

#[test]
fn print_certs_matches_pkcs7() {
    for version in VERSIONS {
        let dir = cms_dir(version);
        for name in ["certs", "certs3", "certs-crl"] {
            let message = parse(&dir, &format!("pkcs7/{name}.der"));
            let printed = signed(&message, name).print_certificates(NameFlags::DEFAULT);
            let expected = read(&dir.join(format!("pkcs7/{name}.print_certs.txt")));
            assert!(expected.starts_with(&printed), "{version} {name}");
            if name != "certs-crl" {
                assert_eq!(printed, expected, "{version} {name}");
            }
        }
    }
}

#[test]
fn other_content_types_read_and_build_as_the_oracle_writes_them() {
    for version in VERSIONS {
        let dir = cms_dir(version);
        let content = read(&dir.join("inputs/msg.txt"));
        let data = parse(&dir, "other/data.der");
        assert_eq!(data.content(), &Content::Data(content.clone()), "{version}");
        assert_eq!(
            ContentInfo::data(&content).to_ber(),
            data.to_ber(),
            "{version}"
        );
        for (name, digest) in [
            ("digested", Digest::Sha1),
            ("digested-sha512", Digest::Sha512),
        ] {
            let file = parse(&dir, &format!("other/{name}.der"));
            let Content::DigestedData(digested) = file.content() else {
                panic!("{name}: not DigestedData");
            };
            assert_eq!(
                digested.verify(None),
                Ok(content.as_slice()),
                "{version} {name}"
            );
            let built = DigestedData::build(oid::DATA, &content, digest).expect("built");
            assert_eq!(built.to_ber(), file.to_ber(), "{version} {name}");
        }
        let encrypted = parse(&dir, "other/encrypted.der");
        let Content::EncryptedData(value) = encrypted.content() else {
            panic!("not EncryptedData");
        };
        let info = value.encrypted_content_info();
        assert_eq!(info.content_type(), &oid::DATA);
        let aes128_cbc = ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.2");
        assert_eq!(info.content_encryption_algorithm().oid(), &aes128_cbc);
        assert_eq!(
            info.encrypted_content().map(<[u8]>::len),
            Some((content.len() / 16 + 1) * 16)
        );
        let rebuilt = EncryptedData::build(
            EncryptedContentInfo::new(
                oid::DATA,
                info.content_encryption_algorithm().clone(),
                info.encrypted_content().map(<[u8]>::to_vec),
            ),
            None,
        )
        .expect("built");
        assert_eq!(rebuilt.to_ber(), encrypted.to_ber(), "{version}");
        check_recipients(&dir, version);
    }
}

fn check_recipients(dir: &Path, version: &str) {
    let rsa = certificate(dir, "RSA");
    let expected: [(&str, &str); 7] = [
        ("enveloped-ktri", "ktri"),
        ("enveloped-ktri-keyid", "ktri-keyid"),
        ("enveloped-kari", "kari"),
        ("enveloped-kekri", "kekri"),
        ("enveloped-pwri", "pwri"),
        ("enveloped-stream", "ktri"),
        ("pkcs7-enveloped", "ktri"),
    ];
    for (name, kind) in expected {
        let message = parse(dir, &format!("other/{name}.der"));
        let Content::EnvelopedData(enveloped) = message.content() else {
            panic!("{name}: not EnvelopedData");
        };
        let [recipient] = enveloped.recipient_infos() else {
            panic!("{name}: one recipient");
        };
        match (recipient, kind) {
            (RecipientInfo::KeyTransport(ktri), "ktri") => {
                assert!(matches!(
                    ktri.rid(),
                    CertificateIdentifier::IssuerAndSerialNumber { .. }
                ));
                assert!(ktri.rid().matches(&rsa), "{version} {name}");
                assert_eq!(ktri.version(), 0, "{name}");
                assert_eq!(ktri.encrypted_key().len(), 256, "{name}");
            }
            (RecipientInfo::KeyTransport(ktri), "ktri-keyid") => {
                assert!(matches!(
                    ktri.rid(),
                    CertificateIdentifier::SubjectKeyIdentifier(_)
                ));
                assert!(ktri.rid().matches(&rsa), "{version} {name}");
                assert_eq!(ktri.version(), 2, "{name}");
            }
            (RecipientInfo::KeyAgreement(kari), "kari") => {
                assert_eq!(kari.version(), 3, "{name}");
                assert_eq!(kari.recipient_encrypted_keys().len(), 1, "{name}");
            }
            (RecipientInfo::Kek(kekri), "kekri") => {
                assert_eq!(kekri.version(), 4, "{name}");
                assert_eq!(kekri.key_identifier(), [1], "{name}");
            }
            (RecipientInfo::Password(pwri), "pwri") => {
                assert_eq!(pwri.version(), 0, "{name}");
                assert!(pwri.key_derivation_algorithm().is_some(), "{name}");
            }
            (other, _) => panic!("{version} {name}: {other:?}"),
        }
        assert!(
            enveloped
                .encrypted_content_info()
                .encrypted_content()
                .is_some(),
            "{name}"
        );
    }
    let kem = dir.join("other/enveloped-kem.der");
    if kem.exists() {
        let message = ContentInfo::from_ber(&read(&kem)).expect("kem");
        let Content::EnvelopedData(enveloped) = message.content() else {
            panic!("kem: not EnvelopedData");
        };
        assert!(matches!(
            enveloped.recipient_infos(),
            [RecipientInfo::Kem(_)]
        ));
    }
}

#[test]
fn signer_keys_are_the_certificates_keys() {
    let dir = cms_dir("4.1.1");
    for entry in fs::read_dir(dir.join("keys")).expect("keys") {
        let path = entry.expect("entry").path();
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("name")
            .to_owned();
        let key = PrivateKey::from_pem(&read(&path)).expect("key");
        let certificate = certificate(&dir, &name);
        assert_eq!(
            certificate.public_key().expect("public"),
            key.public_key(),
            "{name}"
        );
    }
}
