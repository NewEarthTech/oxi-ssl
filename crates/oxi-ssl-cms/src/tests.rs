//! Tests across the modules of the cms options: receipts, `-resign`, a
//! digest given in place of the content, verification signer by signer,
//! cofactor ECDH, the originator's certificate, PSS settings, and printing.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_asn1::DateTime;
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::{PointFormat, PrivateKey, PublicKey};
use oxi_ssl_pkey::{ec, ed25519};
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::{
    Algorithm, AttributeValue, Certificate, CertificateBuilder, GeneralName, Name, NameFlags,
    SerialNumber, TrustStore, Validity, name::attribute,
};

use crate::{
    Attribute, ContentInfo, DecryptOptions, DecryptionKey, EnvelopedDataBuilder, Error, PssSalt,
    Receipt, ReceiptRequest, ReceiptsFrom, Recipient, RecipientInfo, SignedDataBuilder, Signer,
    Step, VerifyOptions, message_signature_digest_attribute, oid,
};

/// Counts up from where it starts, so two runs draw the same bytes.
struct Counter(u8);

impl Rng for Counter {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
        for byte in dest {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

fn name(common_name: &str) -> Name {
    Name::from_attributes([(
        attribute::COMMON_NAME,
        AttributeValue::Utf8(common_name.into()),
    )])
}

/// A certificate for `public`, named `subject`, signed by the Ed25519 key
/// of seed 1 with serial number `serial`.
fn certificate(public: &PublicKey, subject: &str, serial: u8) -> Certificate {
    let issuer = PrivateKey::from(ed25519::SigningKey::from_seed(&[1; 32]));
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("time"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("time"),
    );
    CertificateBuilder::new(
        SerialNumber::from_unsigned(&[serial]).expect("serial"),
        name("ca"),
        validity,
        name(subject),
        public,
    )
    .sign_deterministic(
        &issuer,
        Algorithm::for_key(issuer.algorithm(), None).expect("Ed25519"),
    )
    .expect("certificate")
}

/// The CA of [`certificate`], self-signed.
fn ca() -> Certificate {
    let key = PrivateKey::from(ed25519::SigningKey::from_seed(&[1; 32]));
    certificate_with(&key, "ca", &key.public_key(), "ca", 1, true)
}

/// An Ed25519 signer of seed `seed`.
fn signer(seed: u8, subject: &str) -> (Certificate, PrivateKey) {
    let key = PrivateKey::from(ed25519::SigningKey::from_seed(&[seed; 32]));
    (certificate(&key.public_key(), subject, seed), key)
}

fn options() -> VerifyOptions<'static> {
    let mut options = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("time"));
    options.no_verify = true;
    options
}

fn request(identifier: u8) -> ReceiptRequest {
    ReceiptRequest {
        signed_content_identifier: vec![identifier; 32],
        receipts_from: ReceiptsFrom::AllOrFirstTier(0),
        receipts_to: vec![vec![GeneralName::Rfc822Name(String::from("a@example"))]],
    }
}

/// `content` signed attached by the Ed25519 signer of seed 2, asking for
/// a receipt when `asks` holds a request.
fn original(content: &[u8], asks: Option<&ReceiptRequest>) -> ContentInfo {
    let (certificate, key) = signer(2, "original");
    let mut signer = Signer::new(&certificate, &key).expect("signer");
    if let Some(request) = asks {
        signer = signer.signed_attribute(request.attribute());
    }
    SignedDataBuilder::new(content)
        .attached()
        .signer(signer)
        .sign_deterministic()
        .expect("signs")
}

/// A signed receipt of `receipt` with these signed attributes besides
/// the content type and digest, by the Ed25519 signer of seed 3.
fn signed_receipt(
    receipt: &[u8],
    content_type: oxi_ssl_asn1::ObjectIdentifier,
    extra: Vec<Attribute>,
) -> ContentInfo {
    let (certificate, key) = signer(3, "recipient");
    let mut signer = Signer::new(&certificate, &key).expect("signer");
    for attribute in extra {
        signer = signer.signed_attribute(attribute);
    }
    SignedDataBuilder::new(receipt)
        .content_type(content_type)
        .attached()
        .signer(signer)
        .sign_deterministic()
        .expect("signs")
}

#[test]
fn a_receipt_answers_the_first_signers_request_and_nothing_else() {
    let message = original(b"hello\n", Some(&request(7)));
    let signed = message.signed_data().expect("SignedData");
    let (receipt, digest) = signed.receipt().expect("receipt");
    let first = &signed.signer_infos()[0];
    assert_eq!(receipt.signed_content_identifier, vec![7; 32]);
    assert_eq!(receipt.originator_signature_value, first.signature());
    assert_eq!(receipt.content_type, oid::DATA);
    let attributes = first.signed_attributes().expect("attributes");
    assert_eq!(
        digest,
        crate::algorithm::digest(Digest::Sha512, &attributes.to_der()),
        "the digest of the signed attributes under the signer's digest"
    );
    let good = signed_receipt(
        &receipt.to_der(),
        oid::RECEIPT,
        vec![message_signature_digest_attribute(&digest)],
    );
    let good = good.signed_data().expect("SignedData");
    assert_eq!(good.verify(&TrustStore::new(), &options()).err(), None);
    assert_eq!(signed.check_receipt(good), Ok(()));
    assert_eq!(
        good.signer_infos()[0]
            .signed_attributes()
            .and_then(crate::Attributes::message_signature_digest),
        Some(digest.as_slice())
    );

    let mut wrong = digest.clone();
    wrong[5] ^= 1;
    let cases: Vec<(
        Vec<u8>,
        oxi_ssl_asn1::ObjectIdentifier,
        Vec<Attribute>,
        Error,
    )> = vec![
        (
            receipt.to_der(),
            oid::RECEIPT,
            Vec::new(),
            Error::NoMsgSigDigest,
        ),
        (
            receipt.to_der(),
            oid::RECEIPT,
            vec![message_signature_digest_attribute(&wrong)],
            Error::MsgSigDigestMismatch,
        ),
        (
            Receipt {
                signed_content_identifier: vec![8; 32],
                ..receipt.clone()
            }
            .to_der(),
            oid::RECEIPT,
            vec![message_signature_digest_attribute(&digest)],
            Error::ContentIdentifierMismatch,
        ),
        (
            Receipt {
                originator_signature_value: vec![0; 64],
                ..receipt.clone()
            }
            .to_der(),
            oid::RECEIPT,
            vec![message_signature_digest_attribute(&digest)],
            Error::NoMatchingSignature,
        ),
        (
            Receipt {
                content_type: oid::SIGNED_DATA,
                ..receipt.clone()
            }
            .to_der(),
            oid::RECEIPT,
            vec![message_signature_digest_attribute(&digest)],
            Error::ReceiptContentTypeMismatch,
        ),
        (
            vec![0x30, 0x00],
            oid::RECEIPT,
            Vec::new(),
            Error::ReceiptDecode,
        ),
        (
            receipt.to_der(),
            oid::DATA,
            vec![message_signature_digest_attribute(&digest)],
            Error::NotReceipt,
        ),
    ];
    for (body, content_type, extra, expected) in cases {
        let bad = signed_receipt(&body, content_type, extra);
        assert_eq!(
            signed.check_receipt(bad.signed_data().expect("SignedData")),
            Err(expected)
        );
    }
    // A message whose first signer asks for nothing gives no receipt, and
    // a receipt for it finds no request.
    let plain = original(b"hello\n", None);
    let plain = plain.signed_data().expect("SignedData");
    assert_eq!(plain.receipt().err(), Some(Error::NoReceiptRequest));
    let answered_for_plain = Receipt {
        originator_signature_value: plain.signer_infos()[0].signature().to_vec(),
        ..receipt.clone()
    };
    let answered = signed_receipt(
        &answered_for_plain.to_der(),
        oid::RECEIPT,
        vec![message_signature_digest_attribute(&digest)],
    );
    assert_eq!(
        plain.check_receipt(answered.signed_data().expect("SignedData")),
        Err(Error::NoReceiptRequest)
    );
}

#[test]
fn a_request_prints_as_the_oracle_prints_it() {
    let mut request = request(0xab);
    request.signed_content_identifier = (0..20).collect();
    assert_eq!(
        String::from_utf8(request.print()).expect("text"),
        "  Signed Content ID:\n    0000 - 00 01 02 03 04 05 06 07-08 09 0a 0b 0c 0d 0e 0f   ................\n    0010 - 10 11 12 13                                       ....\n  Receipts From: All\n  Receipts To:\n    email:a@example\n"
    );
    request.receipts_from = ReceiptsFrom::AllOrFirstTier(-1);
    request.receipts_to = vec![vec![
        GeneralName::DnsName(String::from("h.example")),
        GeneralName::IpAddress(vec![192, 0, 2, 1]),
    ]];
    let text = String::from_utf8(request.print()).expect("text");
    assert!(text.contains("  Receipts From Unknown (-1)\n"), "{text}");
    assert!(
        text.ends_with("  Receipts To:\n    DNS:h.example\n    IP Address:192.0.2.1\n"),
        "{text}"
    );
    request.receipts_from =
        ReceiptsFrom::ReceiptList(vec![vec![GeneralName::Uri(String::from("u:x"))]]);
    let text = String::from_utf8(request.print()).expect("text");
    assert!(
        text.contains("  Receipts From List:\n    URI:u:x\n  Receipts To:\n"),
        "{text}"
    );
    request.receipts_from = ReceiptsFrom::AllOrFirstTier(1);
    assert!(
        String::from_utf8(request.print())
            .expect("text")
            .contains("  Receipts From: First Tier\n")
    );
}

#[test]
fn resigning_copies_the_digest_and_keeps_the_signers_there() {
    let message = original(b"hello\n", None);
    let signed = message.signed_data().expect("SignedData");
    let before = signed.signer_infos()[0].clone();
    let (certificate, key) = signer(4, "added");
    let added = Signer::new(&certificate, &key).expect("signer");
    let resigned = signed
        .resign_deterministic(&added, true, None, &[])
        .expect("resigns");
    let resigned = resigned.signed_data().expect("SignedData");
    assert_eq!(resigned.signer_infos().len(), 2);
    assert!(
        resigned.signer_infos().contains(&before),
        "the first signer kept as it was"
    );
    assert!(resigned.certificates().any(|held| *held == certificate));
    assert_eq!(
        resigned.digest_algorithms().len(),
        1,
        "one digest, listed once"
    );
    let mut verify = options();
    verify.certificates = core::slice::from_ref(&certificate);
    let (original_certificate, _) = signer(2, "original");
    let both = [certificate.clone(), original_certificate];
    verify.certificates = &both;
    assert_eq!(resigned.verify(&TrustStore::new(), &verify).err(), None);
    // Without its certificate the message names a signer it does not carry.
    let bare = signed
        .resign_deterministic(&added, false, None, &[])
        .expect("resigns");
    assert!(
        !bare
            .signed_data()
            .expect("SignedData")
            .certificates()
            .any(|held| *held == certificate)
    );
    // A signer without attributes gets an empty signature and needs no
    // matching digest; one under another digest finds none to copy.
    let unsigned = signed
        .resign_deterministic(&added.clone().no_attributes(), true, None, &[])
        .expect("resigns");
    let unsigned = unsigned.signed_data().expect("SignedData");
    assert!(
        unsigned
            .signer_infos()
            .iter()
            .any(|info| info.signature().is_empty() && info.signed_attributes().is_none())
    );
    let p256 = ec::PrivateKey::from_bytes(ec::Curve::P256, &[5; 32]).expect("key");
    let p256 = PrivateKey::from(p256);
    let p256_certificate = certificate_for(&p256, "p256", 5);
    let other_digest = Signer::new(&p256_certificate, &p256).expect("signer");
    assert_eq!(
        signed
            .resign_deterministic(&other_digest, true, None, &[])
            .err(),
        Some(Error::NoMatchingDigest)
    );
    assert_eq!(
        signed
            .resign_deterministic(&other_digest.digest(Digest::Sha512), true, None, &[])
            .err(),
        None
    );
}

/// A resigner copies only a digest a valid signer signed, and only one that
/// is the content's when the content is at hand; OpenSSL copies it
/// unchecked (docs/research/cli-cms.md, "-resign").
#[test]
fn resigning_copies_only_a_vouched_digest() {
    let (certificate, key) = signer(4, "added");
    let added = Signer::new(&certificate, &key).expect("signer");
    // The source signer's signature, the last bytes of the message, broken.
    let mut tampered = original(b"hello\n", None).to_ber().to_vec();
    if let Some(last) = tampered.last_mut() {
        *last ^= 1;
    }
    let tampered = ContentInfo::from_ber(&tampered).expect("parses");
    assert_eq!(
        tampered
            .signed_data()
            .expect("SignedData")
            .resign_deterministic(&added, true, None, &[])
            .err(),
        Some(Error::SignatureFailure { signer: 0 })
    );
    // Detached, the content given must be the one signed.
    let (source, source_key) = signer(2, "original");
    let detached = SignedDataBuilder::new(b"hello\n")
        .signer(Signer::new(&source, &source_key).expect("signer"))
        .sign_deterministic()
        .expect("signs");
    let detached = detached.signed_data().expect("SignedData");
    assert_eq!(
        detached
            .resign_deterministic(&added, true, Some(b"other\n"), &[])
            .err(),
        Some(Error::ContentVerify {
            signer: 0,
            cause: crate::ContentFailure::Mismatch
        })
    );
    for content in [Some(&b"hello\n"[..]), None] {
        assert_eq!(
            detached
                .resign_deterministic(&added, true, content, &[])
                .err(),
            None
        );
    }
    // The source signer's certificate must be found, in the message or
    // among the certificates given.
    let bare = SignedDataBuilder::new(b"hello\n")
        .attached()
        .no_signer_certificates()
        .signer(Signer::new(&source, &source_key).expect("signer"))
        .sign_deterministic()
        .expect("signs");
    let bare = bare.signed_data().expect("SignedData");
    assert_eq!(
        bare.resign_deterministic(&added, true, None, &[]).err(),
        Some(Error::SignerCertificateNotFound { signer: 0 })
    );
    assert_eq!(
        bare.resign_deterministic(&added, true, None, core::slice::from_ref(&source))
            .err(),
        None
    );
}

fn certificate_for(key: &PrivateKey, subject: &str, serial: u8) -> Certificate {
    certificate(&key.public_key(), subject, serial)
}

#[test]
fn a_given_digest_is_signed_as_given() {
    let (certificate, key) = signer(2, "original");
    let given = [0x5a; 7];
    let message = SignedDataBuilder::new(b"ignored")
        .attached()
        .message_digest(&given)
        .signer(Signer::new(&certificate, &key).expect("signer"))
        .sign_deterministic()
        .expect("signs");
    let signed = message.signed_data().expect("SignedData");
    assert_eq!(signed.encapsulated_content().content(), None, "detached");
    let attributes = signed.signer_infos()[0]
        .signed_attributes()
        .expect("attributes");
    assert_eq!(attributes.message_digest(), Some(&given[..]));
    let no_attributes = SignedDataBuilder::new(b"")
        .message_digest(&given)
        .signer(
            Signer::new(&certificate, &key)
                .expect("signer")
                .no_attributes(),
        )
        .sign_deterministic();
    assert_eq!(no_attributes.err(), Some(Error::OperationUnsupported));
}

#[test]
fn signers_are_checked_one_by_one() {
    let (first, first_key) = signer(2, "first");
    let (second, second_key) = signer(3, "second");
    let message = SignedDataBuilder::new(b"hello\n")
        .attached()
        .signer(Signer::new(&first, &first_key).expect("signer"))
        .signer(Signer::new(&second, &second_key).expect("signer"))
        .sign_deterministic()
        .expect("signs");
    let signed = message.signed_data().expect("SignedData");
    let mut store = TrustStore::new();
    store.add(ca());
    let mut verify = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("time"));
    verify.path.purpose = None;
    let report = signed.verify_each(&store, &verify).expect("verifies");
    assert!(report.verified());
    assert!(
        report
            .signers()
            .iter()
            .all(|s| s.path().passed() && s.attributes().passed() && s.content().passed())
    );
    // The content check fails for both, the paths pass.
    verify.content = Some(b"other\n");
    let report = signed.verify_each(&store, &verify).expect("runs");
    assert!(!report.verified());
    assert!(matches!(
        report.first_error(),
        Some(Error::ContentVerify { signer: 0, .. })
    ));
    // No path checked: those steps are skipped, which fails no signer.
    verify.content = None;
    verify.no_verify = true;
    let report = signed.verify_each(&store, &verify).expect("runs");
    assert!(report.verified());
    assert!(report.signers().iter().all(|s| *s.path() == Step::Skipped));
    // An untrusted path fails a signer's first step and skips the rest.
    verify.no_verify = false;
    let report = signed
        .verify_each(&TrustStore::new(), &verify)
        .expect("runs");
    assert!(!report.verified());
    let first = &report.signers()[0];
    assert!(matches!(
        first.path(),
        Step::Failed(Error::CertificateVerify { signer: 0, .. })
    ));
    assert_eq!(
        (first.attributes(), first.content()),
        (&Step::Skipped, &Step::Skipped)
    );
    assert!(matches!(
        first.error(),
        Some(Error::CertificateVerify { .. })
    ));
}

#[test]
fn no_chain_leaves_the_message_certificates_out_of_the_path() {
    let root = PrivateKey::from(ed25519::SigningKey::from_seed(&[1; 32]));
    let int_key = PrivateKey::from(ed25519::SigningKey::from_seed(&[20; 32]));
    let int = certificate_with(&root, "ca", &int_key.public_key(), "int", 20, true);
    let key = PrivateKey::from(ed25519::SigningKey::from_seed(&[21; 32]));
    let leaf = certificate_with(&int_key, "int", &key.public_key(), "leaf", 21, false);
    let message = SignedDataBuilder::new(b"hello\n")
        .attached()
        .signer(Signer::new(&leaf, &key).expect("signer"))
        .certificate(int.clone())
        .sign_deterministic()
        .expect("signs");
    let signed = message.signed_data().expect("SignedData");
    let mut store = TrustStore::new();
    store.add(ca());
    let mut verify = VerifyOptions::new(DateTime::new(2027, 1, 1, 0, 0, 0).expect("time"));
    verify.path.purpose = None;
    assert_eq!(signed.verify(&store, &verify).err(), None);
    verify.no_chain = true;
    assert!(matches!(
        signed.verify(&store, &verify),
        Err(Error::CertificateVerify { signer: 0, .. })
    ));
    assert!(matches!(
        signed
            .verify_each(&store, &verify)
            .map(|report| report.verified()),
        Ok(false)
    ));
    let extra = [int];
    verify.certificates = &extra;
    assert_eq!(
        signed.verify(&store, &verify).err(),
        None,
        "-certfile still serves"
    );
}

/// A certificate for `public` named `subject`, issued by `issuer_key` as
/// `issuer`, a CA when `ca` is set.
fn certificate_with(
    issuer_key: &PrivateKey,
    issuer: &str,
    public: &PublicKey,
    subject: &str,
    serial: u8,
    ca: bool,
) -> Certificate {
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("time"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("time"),
    );
    let mut builder = CertificateBuilder::new(
        SerialNumber::from_unsigned(&[serial]).expect("serial"),
        name(issuer),
        validity,
        name(subject),
        public,
    );
    if ca {
        builder = builder.extension(oxi_ssl_x509::Extension::from_value(
            true,
            &oxi_ssl_x509::BasicConstraints {
                ca: true,
                path_len_constraint: None,
            },
        ));
    }
    builder
        .sign_deterministic(
            issuer_key,
            Algorithm::for_key(issuer_key.algorithm(), None).expect("Ed25519"),
        )
        .expect("certificate")
}

/// A P-256 recipient and its certificate.
fn p256(seed: u8) -> (Certificate, PrivateKey) {
    let key =
        PrivateKey::from(ec::PrivateKey::from_bytes(ec::Curve::P256, &[seed; 32]).expect("key"));
    (certificate_for(&key, "ecdh", seed), key)
}

#[test]
fn cofactor_ecdh_names_its_scheme_and_decrypts() {
    let (certificate, key) = p256(9);
    for (cofactor, scheme) in [
        (false, "1.3.133.16.840.63.0.2"),
        (true, "1.3.133.16.840.63.0.3"),
    ] {
        let mut recipient = Recipient::certificate(&certificate);
        if cofactor {
            recipient = recipient.cofactor();
        }
        let message = EnvelopedDataBuilder::new(b"secret\n")
            .recipient(recipient)
            .build(&mut Counter(1))
            .expect("encrypts");
        let crate::Content::EnvelopedData(enveloped) = message.content() else {
            panic!("EnvelopedData");
        };
        let RecipientInfo::KeyAgreement(kari) = &enveloped.recipient_infos()[0] else {
            panic!("key agreement");
        };
        assert_eq!(
            *kari.key_encryption_algorithm.oid(),
            oxi_ssl_asn1::ObjectIdentifier::from_dotted(scheme)
        );
        let opened = message
            .decrypt(
                &DecryptionKey::PrivateKey {
                    key: &key,
                    certificate: None,
                },
                &DecryptOptions::default(),
                &mut Counter(0),
            )
            .expect("decrypts");
        assert_eq!(*opened, *b"secret\n");
    }
    let x25519 = PrivateKey::from(oxi_ssl_pkey::x25519::PrivateKey::from_bytes(&[3; 32]));
    let x25519_certificate = certificate_for(&x25519, "x25519", 3);
    let refused = EnvelopedDataBuilder::new(b"secret\n")
        .recipient(Recipient::certificate(&x25519_certificate).cofactor())
        .build(&mut Counter(1));
    assert_eq!(refused.err(), Some(Error::UnsupportedAlgorithm));
}

#[test]
fn an_originator_certificate_takes_the_place_of_the_message_key() {
    let (certificate, key) = p256(9);
    let message = EnvelopedDataBuilder::new(b"secret\n")
        .recipient(Recipient::certificate(&certificate))
        .build(&mut Counter(1))
        .expect("encrypts");
    let crate::Content::EnvelopedData(enveloped) = message.content() else {
        panic!("EnvelopedData");
    };
    let RecipientInfo::KeyAgreement(kari) = &enveloped.recipient_infos()[0] else {
        panic!("key agreement");
    };
    let point = kari.originator.public_key().expect("originator key");
    let ephemeral = PublicKey::Ec {
        key: ec::PublicKey::from_sec1(ec::Curve::P256, point).expect("point"),
        point_format: PointFormat::Uncompressed,
    };
    let originator = self::certificate(&ephemeral, "originator", 11);
    let decrypt = |originator: Option<&Certificate>| {
        let options = DecryptOptions {
            originator,
            ..DecryptOptions::default()
        };
        message
            .decrypt(
                &DecryptionKey::PrivateKey {
                    key: &key,
                    certificate: None,
                },
                &options,
                &mut Counter(0),
            )
            .map(|content| content.to_vec())
    };
    assert_eq!(
        decrypt(Some(&originator)),
        Ok(b"secret\n".to_vec()),
        "the same key, from a certificate"
    );
    // The user keying material goes into the key derivation with the
    // originator's certificate too.
    let with_ukm = EnvelopedDataBuilder::new(b"secret\n")
        .recipient(Recipient::certificate(&certificate).ukm(b"user keying material"))
        .build(&mut Counter(1))
        .expect("encrypts");
    let crate::Content::EnvelopedData(enveloped) = with_ukm.content() else {
        panic!("EnvelopedData");
    };
    let RecipientInfo::KeyAgreement(kari) = &enveloped.recipient_infos()[0] else {
        panic!("key agreement");
    };
    assert_eq!(kari.ukm.as_deref(), Some(&b"user keying material"[..]));
    let point = kari.originator.public_key().expect("originator key");
    let ephemeral = PublicKey::Ec {
        key: ec::PublicKey::from_sec1(ec::Curve::P256, point).expect("point"),
        point_format: PointFormat::Uncompressed,
    };
    let ukm_originator = self::certificate(&ephemeral, "originator", 12);
    let options = DecryptOptions {
        originator: Some(&ukm_originator),
        ..DecryptOptions::default()
    };
    assert_eq!(
        with_ukm
            .decrypt(
                &DecryptionKey::PrivateKey {
                    key: &key,
                    certificate: None,
                },
                &options,
                &mut Counter(0),
            )
            .map(|content| content.to_vec()),
        Ok(b"secret\n".to_vec()),
        "with user keying material"
    );
    assert_eq!(
        decrypt(Some(&certificate)),
        Err(Error::KeyUnwrap),
        "another key"
    );
    let (rsa_like, _) = signer(2, "ed25519");
    assert_eq!(
        decrypt(Some(&rsa_like)),
        Err(Error::KeyAgreement),
        "no agreement with that key"
    );
    let (p384_certificate, _) = {
        let key =
            PrivateKey::from(ec::PrivateKey::from_bytes(ec::Curve::P384, &[4; 48]).expect("key"));
        (certificate_for(&key, "p384", 4), key)
    };
    assert_eq!(
        decrypt(Some(&p384_certificate)),
        Err(Error::KeyAgreement),
        "another curve"
    );
}

#[test]
fn pss_settings_set_the_salt_and_mgf1() {
    let key = PrivateKey::Rsa(
        oxi_ssl_pkey::rsa::RsaPrivateKey::generate(1024, &[1, 0, 1], &mut oxi_ssl_rand::SystemRng)
            .expect("key"),
    );
    let digest = Digest::Sha256;
    let parameters = |settings: crate::PssSettings| {
        crate::algorithm::signature_algorithm(&key, digest, crate::RsaPadding::Pss, settings)
    };
    let salt_of = |salt| {
        parameters(crate::PssSettings {
            salt: Some(salt),
            ..crate::PssSettings::default()
        })
        .map(|identifier| {
            let x509 =
                oxi_ssl_x509::SignatureAlgorithm::from_der(&identifier.to_der()).expect("PSS");
            match x509 {
                oxi_ssl_x509::SignatureAlgorithm::RsaPss(parameters) => parameters.salt_length,
                _ => u64::MAX,
            }
        })
    };
    // 1024 bits: an encoded message of 128 bytes, so 128 - 32 - 2 = 94.
    assert_eq!(salt_of(PssSalt::Digest), Ok(32));
    assert_eq!(salt_of(PssSalt::Max), Ok(94));
    assert_eq!(salt_of(PssSalt::AutoDigestMax), Ok(32));
    assert_eq!(salt_of(PssSalt::Length(0)), Ok(0));
    assert_eq!(salt_of(PssSalt::Length(94)), Ok(94));
    assert_eq!(salt_of(PssSalt::Length(95)), Err(Error::Signing));
    let identifier = parameters(crate::PssSettings {
        mgf1: Some(Digest::Sha384),
        ..crate::PssSettings::default()
    })
    .expect("PSS");
    let Ok(oxi_ssl_x509::SignatureAlgorithm::RsaPss(parameters)) =
        oxi_ssl_x509::SignatureAlgorithm::from_der(&identifier.to_der())
    else {
        panic!("PSS");
    };
    assert_eq!(
        (
            parameters.digest,
            parameters.mgf1_digest,
            parameters.salt_length
        ),
        (Digest::Sha256, Digest::Sha384, 32)
    );
}

#[test]
fn names_print_under_the_flags_given() {
    let message = original(b"hello\n", None);
    let default = String::from_utf8(message.print().expect("prints")).expect("text");
    assert!(
        default.contains("          issuer:           CN=ca\n"),
        "{default}"
    );
    let multiline =
        String::from_utf8(message.print_with(NameFlags::MULTILINE).expect("prints")).expect("text");
    assert!(
        multiline.contains("          issuer:           commonName                = ca\n"),
        "{multiline}"
    );
    for flags in [NameFlags::COMPAT, NameFlags::ONELINE] {
        let text = String::from_utf8(message.print_with(flags).expect("prints")).expect("text");
        assert!(text.contains("          issuer: CN=ca\n"), "{text}");
    }
    let pkcs7 = String::from_utf8(message.print_pkcs7().expect("prints")).expect("text");
    assert!(pkcs7.starts_with("PKCS7: \n  type: pkcs7-signedData (1.2.840.113549.1.7.2)\n  d.sign: \n    version: 1\n    md_algs:\n"), "{pkcs7}");
    assert!(
        pkcs7.contains(
            "    contents: \n      type: pkcs7-data (1.2.840.113549.1.7.1)\n      d.data: \n"
        ),
        "{pkcs7}"
    );
    assert!(
        pkcs7.contains("    cert:\n        cert_info: \n"),
        "{pkcs7}"
    );
    assert!(pkcs7.contains("    signer_info:\n        version: 1\n        issuer_and_serial: \n          issuer: CN=ca\n          serial: 2\n"), "{pkcs7}");
    let detached = SignedDataBuilder::new(b"x")
        .sign_deterministic()
        .expect("signs");
    let text = String::from_utf8(detached.print_pkcs7().expect("prints")).expect("text");
    assert!(text.contains("    md_algs:\n      <EMPTY>\n"), "{text}");
    assert!(text.contains("      d.data: <ABSENT>\n"), "{text}");
    assert!(
        text.ends_with("    signer_info:\n      <EMPTY>\n"),
        "{text}"
    );
}
