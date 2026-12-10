//! `certificate_authorities` in a TLS 1.3 ClientHello (`s_client
//! -requestCAfile`), and the extended certificates of `-xcert`: each
//! checked against the peer's offer as `s_server` and `s_client` 4.1.1
//! check them, every check reported, and the valid ones alone chosen
//! among.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::Mutex;

use oxi_ssl_asn1::DateTime;
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_x509::{Algorithm, AttributeValue, Certificate, CertificateBuilder, Name, Validity};

use super::tls12::TLS12;
use super::{NOW, TrustExactly, ed25519_key, identity, ml_dsa_key, p256_key, pump, self_signed};
use crate::test_support::TestRng;
use crate::{
    AlertDescription, CertificateVerifier, CertifiedKey, ChainCheck, ChainChecks, ClientAuth,
    ClientConfig, Connection, Error, ExtendedCertificate, NamedGroup, ProtocolVersion,
    ServerConfig, SignatureScheme, UnixTime,
};

/// A name of one common name.
fn name(text: &str) -> Name {
    Name::from_attributes([(
        oxi_ssl_x509::name::attribute::COMMON_NAME,
        AttributeValue::Utf8(text.into()),
    )])
}

/// A certificate for `key` named `subject`, signed by `issuer_key` under
/// `issuer`'s name.
fn issued(key: &PrivateKey, subject: &str, issuer_key: &PrivateKey, issuer: &str) -> Certificate {
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let algorithm = Algorithm::for_key(
        issuer_key.algorithm(),
        matches!(issuer_key, PrivateKey::Ec { .. }).then_some(oxi_ssl_hash::Algorithm::Sha256),
    )
    .expect("an algorithm");
    CertificateBuilder::new(
        7.into(),
        name(issuer),
        validity,
        name(subject),
        &key.public_key(),
    )
    .sign_deterministic(issuer_key, algorithm)
    .expect("signs")
}

/// Every check reported, by index, and the index whose report ends the
/// handshake.
#[derive(Default)]
struct Reported {
    checks: Mutex<Vec<(usize, ChainCheck)>>,
    refuse: Option<usize>,
}

impl ChainChecks for Reported {
    fn checked(&self, index: usize, check: &ChainCheck) -> Result<(), Error> {
        self.checks.lock().expect("lock").push((index, *check));
        if self.refuse == Some(index) {
            return Err(Error::InvalidConfig);
        }
        Ok(())
    }
}

impl Reported {
    fn valid(&self) -> Vec<bool> {
        self.checks
            .lock()
            .expect("lock")
            .iter()
            .map(|(_, check)| check.valid)
            .collect()
    }
}

/// A verifier that takes any chain.
struct AnyChain;

impl CertificateVerifier for AnyChain {
    fn verify(
        &self,
        _: &Certificate,
        _: &[Certificate],
        _: &[Option<Vec<u8>>],
        _: Option<&str>,
        _: UnixTime,
    ) -> Result<(), Error> {
        Ok(())
    }
}

fn extended(
    key: PrivateKey,
    chain: Vec<Certificate>,
    given: Vec<Certificate>,
) -> ExtendedCertificate {
    ExtendedCertificate::new(CertifiedKey::new(chain, key).expect("pair"), given)
}

/// A self-signed extended certificate for `key`.
fn own(key: PrivateKey, serial: u64) -> ExtendedCertificate {
    let certificate = self_signed(&key, serial);
    extended(key, alloc::vec![certificate], Vec::new())
}

/// A handshake between `client` and a server of `certificates` and the
/// default one beside them, which the extended ones replace.
fn served(
    certificates: Vec<ExtendedCertificate>,
    checks: Arc<Reported>,
    client: impl FnOnce(crate::ClientConfigBuilder) -> crate::ClientConfigBuilder,
    server: impl FnOnce(crate::ServerConfigBuilder) -> crate::ServerConfigBuilder,
) -> (Connection, Connection, Result<(), Error>) {
    let (default, _) = identity(p256_key(9), 99);
    let server = server(
        ServerConfig::builder(alloc::vec![default]).extended_certificates(certificates, checks),
    )
    .build()
    .expect("server");
    let client = client(ClientConfig::builder(Arc::new(AnyChain)))
        .build()
        .expect("client");
    let mut client =
        Connection::client(Arc::new(client), Box::new(TestRng::new(1)), NOW).expect("starts");
    let mut server = Connection::server(Arc::new(server), Box::new(TestRng::new(2)));
    let result = pump(&mut client, &mut server);
    (client, server, result)
}

#[test]
fn a_tls13_client_names_its_authorities_and_the_server_reads_them() {
    let first = self_signed(&ed25519_key(1), 1);
    let second = self_signed(&ed25519_key(2), 2);
    let (certified, verifier) = identity(ed25519_key(3), 3);
    for (versions, named) in [
        (&[ProtocolVersion::Tls13, ProtocolVersion::Tls12][..], true),
        (TLS12, false),
    ] {
        let client = ClientConfig::builder(verifier.clone())
            .protocol_versions(versions)
            .certificate_authorities(&[first.clone(), second.clone()])
            .build()
            .expect("client");
        let server = ServerConfig::builder(alloc::vec![
            CertifiedKey::new(certified.chain().to_vec(), ed25519_key(3)).expect("pair")
        ])
        .build()
        .expect("server");
        let mut client =
            Connection::client(Arc::new(client), Box::new(TestRng::new(1)), NOW).expect("starts");
        let mut server = Connection::server(Arc::new(server), Box::new(TestRng::new(2)));
        pump(&mut client, &mut server).expect("handshake");
        let expected = [first.subject().to_der(), second.subject().to_der()];
        assert_eq!(
            server.requested_certificate_authorities(),
            named.then_some(&expected[..]),
            "{versions:?}"
        );
    }
}

/// A certificate whose subject is a common name of `len` bytes.
fn long_named(len: usize) -> Certificate {
    let key = ed25519_key(4);
    let text: String = core::iter::repeat_n('a', len).collect();
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    CertificateBuilder::new(
        1.into(),
        name(&text),
        validity,
        name(&text),
        &key.public_key(),
    )
    .sign_deterministic(
        &key,
        Algorithm::for_key(key.algorithm(), None).expect("Ed25519"),
    )
    .expect("signs")
}

#[test]
fn a_client_holds_its_authorities_to_the_extension_block() {
    let (_, verifier) = identity(ed25519_key(3), 3);
    // Two names past one list's length are refused as the client is built.
    let big = long_named(40_000);
    assert!(matches!(
        ClientConfig::builder(verifier.clone())
            .certificate_authorities(&[big.clone(), big.clone()])
            .build(),
        Err(Error::InvalidConfig)
    ));
    // One that fits its own extension but not beside the rest of the
    // ClientHello is refused before anything is sent.
    let near = long_named(65_400);
    let client = ClientConfig::builder(verifier)
        .certificate_authorities(&[near])
        .build()
        .expect("fits alone");
    assert!(matches!(
        Connection::client(Arc::new(client), Box::new(TestRng::new(1)), NOW),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn a_server_chooses_among_the_valid_extended_certificates_alone() {
    // The client takes ECDSA alone: the Ed25519 chain fails its check, the
    // P-256 one passes, and the default ML-DSA one is never offered.
    let checks = Arc::new(Reported::default());
    let (client, _, result) = served(
        alloc::vec![own(ed25519_key(1), 1), own(p256_key(2), 2)],
        checks.clone(),
        |c| c.signature_schemes(&[SignatureScheme::EcdsaSecp256r1Sha256]),
        |s| s,
    );
    result.expect("handshake");
    assert_eq!(checks.valid(), [false, true]);
    let served = client.peer_certificates()[0].to_der().to_vec();
    assert_eq!(served, self_signed(&p256_key(2), 2).to_der());
    let check = checks.checks.lock().expect("lock")[0].1;
    assert!(!check.sign && !check.explicit_sign && !check.end_entity_signature);
    assert!(check.authority_signatures && check.issuer_name && check.certificate_type);
}

#[test]
fn a_server_with_no_valid_extended_certificate_fails_the_handshake() {
    let checks = Arc::new(Reported::default());
    let (mut client, mut server, result) = served(
        alloc::vec![own(ed25519_key(1), 1)],
        checks.clone(),
        |c| c.signature_schemes(&[SignatureScheme::EcdsaSecp256r1Sha256]),
        |s| s,
    );
    assert!(result.is_err());
    assert_eq!(server.error(), Some(Error::NoCertificate));
    assert_eq!(
        client.receive(&server.take_output(), NOW),
        Err(Error::PeerAlert(AlertDescription::HandshakeFailure))
    );
    assert_eq!(checks.valid(), [false]);
}

#[test]
fn a_refused_report_ends_the_handshake_with_internal_error() {
    let checks = Arc::new(Reported {
        refuse: Some(0),
        ..Reported::default()
    });
    let (mut client, mut server, result) =
        served(alloc::vec![own(ed25519_key(1), 1)], checks, |c| c, |s| s);
    assert!(result.is_err());
    assert_eq!(
        client.receive(&server.take_output(), NOW),
        Err(Error::PeerAlert(AlertDescription::InternalError))
    );
}

#[test]
fn the_curve_and_under_strict_the_authorities_count() {
    // A P-256 key on a curve the client does not list.
    let checks = Arc::new(Reported::default());
    let (_, _, result) = served(
        alloc::vec![own(p256_key(2), 2)],
        checks.clone(),
        |c| {
            c.groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s,
    );
    assert!(result.is_err());
    let check = checks.checks.lock().expect("lock")[0].1;
    assert!(check.sign && !check.end_entity_parameters && !check.valid);
    // An ML-DSA leaf under an Ed25519 authority, for a client that takes
    // ML-DSA alone: valid, unless every flag counts.
    let root = ed25519_key(5);
    let leaf = ml_dsa_key(6);
    let authority = self_signed(&root, 5);
    let authority_name = String::from("test 5");
    let leaf_certificate = issued(&leaf, "leaf", &root, &authority_name);
    let intermediate = issued(&ed25519_key(7), "int", &root, &authority_name);
    for strict in [false, true] {
        let checks = Arc::new(Reported::default());
        let chain = alloc::vec![leaf_certificate.clone(), intermediate.clone()];
        let given = alloc::vec![intermediate.clone()];
        let (_, _, result) = served(
            alloc::vec![extended(ml_dsa_key(6), chain, given)],
            checks.clone(),
            |c| c.signature_schemes(&[SignatureScheme::MlDsa44]),
            |s| s.strict(strict),
        );
        assert_eq!(result.is_ok(), !strict, "strict {strict}");
        let check = checks.checks.lock().expect("lock")[0].1;
        assert!(!check.authority_signatures, "strict {strict}");
    }
    let _ = authority;
}

#[test]
fn tls12_holds_the_end_entity_signature_to_the_client_s_schemes() {
    // A P-256 leaf signed with ECDSA and SHA-256 by another P-256 key:
    // TLS 1.2 checks its signature, which the client must offer, on any
    // curve; one signed with Ed25519 never passes, as 4.1.1 names no scheme
    // for that signature; a self-issued one passes whatever its own.
    let leaf = p256_key(3);
    let certificate = issued(&leaf, "leaf", &p256_key(4), "root");
    let by_ed25519 = issued(&leaf, "leaf", &ed25519_key(5), "root");
    for (certificate, schemes, valid) in [
        (
            &certificate,
            &[SignatureScheme::EcdsaSecp384r1Sha384][..],
            false,
        ),
        (
            &certificate,
            &[
                SignatureScheme::EcdsaSecp384r1Sha384,
                SignatureScheme::EcdsaSecp256r1Sha256,
            ],
            true,
        ),
        (
            &by_ed25519,
            &[
                SignatureScheme::EcdsaSecp256r1Sha256,
                SignatureScheme::Ed25519,
            ],
            false,
        ),
    ] {
        let checks = Arc::new(Reported::default());
        let (_, _, result) = served(
            alloc::vec![extended(
                p256_key(3),
                alloc::vec![(*certificate).clone()],
                Vec::new()
            )],
            checks.clone(),
            |c| c.protocol_versions(TLS12).signature_schemes(schemes),
            |s| s,
        );
        assert_eq!(result.is_ok(), valid, "{schemes:?}");
        assert_eq!(checks.valid(), [valid], "{schemes:?}");
    }
    let checks = Arc::new(Reported::default());
    let (_, _, result) = served(
        alloc::vec![own(p256_key(3), 3)],
        checks.clone(),
        |c| {
            c.protocol_versions(TLS12)
                .signature_schemes(&[SignatureScheme::EcdsaSecp384r1Sha384])
        },
        |s| s,
    );
    result.expect("a self-issued certificate's signature is not checked");
    assert_eq!(checks.valid(), [true]);
}

#[test]
fn a_client_answers_with_a_valid_extended_certificate_or_none() {
    let (server_identity, _) = identity(ed25519_key(1), 1);
    let issuer = self_signed(&ed25519_key(8), 8);
    for (authorities, strict, sends) in [
        (Vec::new(), false, true),
        (alloc::vec![issuer.clone()], false, true),
        (alloc::vec![issuer.clone()], true, false),
    ] {
        let checks = Arc::new(Reported::default());
        let client = ClientConfig::builder(Arc::new(AnyChain))
            .extended_client_certificates(alloc::vec![own(ed25519_key(2), 2)], checks.clone())
            .strict(strict)
            .build()
            .expect("client");
        let mut server = ServerConfig::builder(alloc::vec![
            CertifiedKey::new(server_identity.chain().to_vec(), ed25519_key(1)).expect("pair")
        ])
        .client_auth(ClientAuth::Optional(Arc::new(TrustExactly(self_signed(
            &ed25519_key(2),
            2,
        )))));
        if !authorities.is_empty() {
            server = server.certificate_authorities(&authorities);
        }
        let server = server.build().expect("server");
        let mut client =
            Connection::client(Arc::new(client), Box::new(TestRng::new(1)), NOW).expect("starts");
        let mut server = Connection::server(Arc::new(server), Box::new(TestRng::new(2)));
        pump(&mut client, &mut server).expect("handshake");
        assert_eq!(
            !server.peer_certificates().is_empty(),
            sends,
            "{} names, strict {strict}",
            authorities.len()
        );
        let check = checks.checks.lock().expect("lock")[0].1;
        assert_eq!(check.issuer_name, authorities.is_empty(), "strict {strict}");
    }
}

#[test]
fn tls13_takes_a_key_only_with_a_scheme_of_its_curve() {
    // A P-256 key for a client that takes ECDSA on P-384 alone: its family
    // is offered, a scheme for its curve is not.
    let checks = Arc::new(Reported::default());
    let (_, _, result) = served(
        alloc::vec![own(p256_key(2), 2)],
        checks.clone(),
        |c| c.signature_schemes(&[SignatureScheme::EcdsaSecp384r1Sha384]),
        |s| s,
    );
    assert!(result.is_err());
    let check = checks.checks.lock().expect("lock")[0].1;
    assert!(check.sign && check.explicit_sign && !check.end_entity_signature && !check.valid);
}

#[test]
fn the_last_valid_certificate_of_a_family_is_kept() {
    let checks = Arc::new(Reported::default());
    let (client, _, result) = served(
        alloc::vec![own(ed25519_key(1), 1), own(ed25519_key(2), 2)],
        checks.clone(),
        |c| c,
        |s| s,
    );
    result.expect("handshake");
    assert_eq!(checks.valid(), [true, true]);
    assert_eq!(
        client.peer_certificates()[0].to_der(),
        self_signed(&ed25519_key(2), 2).to_der()
    );
}

/// A TLV of `tag` holding `body`, with a definite length.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = alloc::vec![tag];
    match len {
        0..=127 => out.push(u8::try_from(len).expect("short")),
        128..=255 => out.extend([0x81, u8::try_from(len).expect("short")]),
        _ => {
            out.push(0x82);
            out.extend(u16::try_from(len).expect("short").to_be_bytes());
        }
    }
    out.extend_from_slice(body);
    out
}

/// A name of one RDN that holds `atvs`, each an attribute of `oid`'s
/// contents and a value of `tag` holding `value`.
fn crafted_name(atvs: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
    let rdn: Vec<u8> = atvs
        .iter()
        .flat_map(|(oid, tag, value)| tlv(0x30, &[tlv(0x06, oid), tlv(*tag, value)].concat()))
        .collect();
    tlv(0x30, &tlv(0x31, &rdn))
}

/// The data of a `certificate_authorities` extension listing `names`.
fn authorities_data(names: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = names
        .iter()
        .flat_map(|name| {
            let mut entry = u16::try_from(name.len())
                .expect("short")
                .to_be_bytes()
                .to_vec();
            entry.extend_from_slice(name);
            entry
        })
        .collect();
    let mut data = u16::try_from(body.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    data.extend(body);
    data
}

#[test]
fn authority_names_are_read_as_both_oracles_read_them() {
    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const O: &[u8] = &[0x55, 0x04, 0x0a];
    let good = crafted_name(&[(CN, 0x0c, b"rootA")]);
    // Each name, and whether 4.1.1 and 3.5.10 take a TLS 1.3 ClientHello
    // that lists it, as measured (docs/research/cli-s-client-server.md),
    // but for two forms both oracles read and the ASN.1 readers refuse
    // wherever they meet them: UNIVERSAL 15, a reserved tag
    // (docs/research/x509-oracle.md), and a string in segments that carry
    // its own tag, where X.690 8.23.5 makes them OCTET STRINGs.
    let cases: [(&str, Vec<u8>, bool); 31] = [
        ("one Name", good.clone(), true),
        ("not DER", alloc::vec![0xff], false),
        (
            "a byte after the Name",
            [good.as_slice(), &[0]].concat(),
            false,
        ),
        ("empty", Vec::new(), false),
        ("no RDN", alloc::vec![0x30, 0x00], true),
        ("an empty RDN", tlv(0x30, &[0x31, 0x00]), true),
        (
            "PrintableString with @",
            crafted_name(&[(CN, 0x13, b"a@b")]),
            true,
        ),
        (
            "IA5String past ASCII",
            crafted_name(&[(CN, 0x16, &[0x80])]),
            true,
        ),
        (
            "NumericString of letters",
            crafted_name(&[(CN, 0x12, b"abc")]),
            true,
        ),
        ("TeletexString", crafted_name(&[(CN, 0x14, &[0xe9])]), true),
        ("BIT STRING", crafted_name(&[(CN, 0x03, &[0, b'a'])]), true),
        ("UNIVERSAL 15", crafted_name(&[(CN, 0x0f, b"a")]), false),
        ("SEQUENCE", crafted_name(&[(CN, 0x30, &[])]), true),
        (
            "RDN out of order",
            crafted_name(&[(O, 0x0c, b"zz"), (CN, 0x0c, b"a")]),
            true,
        ),
        (
            "RDN twice the same",
            crafted_name(&[(CN, 0x0c, b"a"), (CN, 0x0c, b"a")]),
            true,
        ),
        (
            "long-form length",
            [
                &[0x30, 0x81, u8::try_from(good.len() - 2).expect("short")],
                &good[2..],
            ]
            .concat(),
            true,
        ),
        (
            "indefinite length",
            [&[0x30, 0x80], &good[2..], &[0, 0]].concat(),
            true,
        ),
        (
            "UTF8String in segments",
            tlv(
                0x30,
                &tlv(
                    0x31,
                    &tlv(
                        0x30,
                        &[&tlv(0x06, CN)[..], &[0x2c, 0x80, 0x04, 0x01, b'a', 0, 0]].concat(),
                    ),
                ),
            ),
            true,
        ),
        (
            "UTF8String in segments of UTF8String",
            tlv(
                0x30,
                &tlv(
                    0x31,
                    &tlv(
                        0x30,
                        &[&tlv(0x06, CN)[..], &[0x2c, 0x80, 0x0c, 0x01, b'a', 0, 0]].concat(),
                    ),
                ),
            ),
            false,
        ),
        (
            "UTF8String not UTF-8",
            crafted_name(&[(CN, 0x0c, &[0xff, 0xfe])]),
            false,
        ),
        (
            "UTF8String of a surrogate",
            crafted_name(&[(CN, 0x0c, &[0xed, 0xa0, 0x80])]),
            false,
        ),
        (
            "BMPString of odd length",
            crafted_name(&[(CN, 0x1e, &[0, b'a', 0])]),
            false,
        ),
        (
            "BMPString of a surrogate",
            crafted_name(&[(CN, 0x1e, &[0xd8, 0x00])]),
            false,
        ),
        (
            "UniversalString past U+10FFFF",
            crafted_name(&[(CN, 0x1c, &[0, 0x11, 0, 0])]),
            false,
        ),
        ("INTEGER", crafted_name(&[(CN, 0x02, &[1])]), false),
        ("OCTET STRING", crafted_name(&[(CN, 0x04, b"a")]), false),
        ("VisibleString", crafted_name(&[(CN, 0x1a, b"a")]), false),
        ("context tag", crafted_name(&[(CN, 0x80, b"a")]), false),
        (
            "RDN as a SEQUENCE",
            tlv(
                0x30,
                &tlv(
                    0x30,
                    &tlv(0x30, &[&tlv(0x06, CN)[..], &tlv(0x0c, b"a")].concat()),
                ),
            ),
            false,
        ),
        (
            "an attribute with two values",
            tlv(
                0x30,
                &tlv(
                    0x31,
                    &tlv(
                        0x30,
                        &[&tlv(0x06, CN)[..], &tlv(0x0c, b"a"), &tlv(0x0c, b"b")].concat(),
                    ),
                ),
            ),
            false,
        ),
        (
            "Name as a SET",
            tlv(
                0x31,
                &tlv(
                    0x31,
                    &tlv(0x30, &[&tlv(0x06, CN)[..], &tlv(0x0c, b"a")].concat()),
                ),
            ),
            false,
        ),
    ];
    for (what, name, taken) in cases {
        for names in [
            alloc::vec![name.clone()],
            alloc::vec![good.clone(), name.clone()],
        ] {
            let data = authorities_data(&names);
            let read = crate::message::read_authorities_extension(&data);
            assert_eq!(read.is_ok(), taken, "{what}: {read:?}");
            if taken {
                assert_eq!(read.ok(), Some(names), "{what}: kept as sent");
            } else {
                assert_eq!(read, Err(Error::DecodeError), "{what}");
            }
            // A TLS 1.2 CertificateRequest's list reads the same way.
            let mut request = alloc::vec![1, 1, 0, 2, 4, 3];
            request.extend_from_slice(&data);
            let read = crate::tls12::message::CertificateRequest12::decode(&request);
            assert_eq!(
                read.is_ok(),
                taken,
                "{what} in a TLS 1.2 CertificateRequest"
            );
        }
    }
}

#[test]
fn a_tls12_chain_its_key_cannot_sign_for_is_valid_and_never_chosen() {
    // A self-signed RSA certificate offered ECDSA with SHA-256 alone: both
    // oracles print Overall Validity OK, Sign with EE key NOT OK and EE
    // signature OK, and choose the P-256 one.
    let checks = Arc::new(Reported::default());
    let ecdsa = || alloc::vec![SignatureScheme::EcdsaSecp256r1Sha256];
    let (client, _, result) = served(
        alloc::vec![own(super::rsa_key(2048), 1), own(p256_key(2), 2)],
        checks.clone(),
        |c| c.protocol_versions(TLS12).signature_schemes(&ecdsa()),
        |s| s,
    );
    result.expect("handshake");
    let rsa = checks.checks.lock().expect("lock")[0].1;
    assert!(
        rsa.valid && !rsa.sign && rsa.end_entity_signature,
        "{rsa:?}"
    );
    assert_eq!(
        client.peer_certificates()[0].to_der(),
        self_signed(&p256_key(2), 2).to_der()
    );
    // Alone, it is valid and the handshake fails, as 4.1.1's does.
    let checks = Arc::new(Reported::default());
    let (_, _, result) = served(
        alloc::vec![own(super::rsa_key(2048), 1)],
        checks.clone(),
        |c| c.protocol_versions(TLS12).signature_schemes(&ecdsa()),
        |s| s,
    );
    assert!(result.is_err());
    assert_eq!(checks.valid(), [true]);
}

#[test]
fn a_strict_tls13_client_sends_an_rsassa_pss_certificate() {
    // A TLS 1.3 request names no certificate type, and both oracles check
    // none for an RSASSA-PSS key: under -strict the certificate is valid
    // and sent, where an RSA or EC one is not.
    let PrivateKey::Rsa(rsa) = super::rsa_key(2048) else {
        unreachable!("an rsaEncryption key")
    };
    let pss = PrivateKey::RsaPss {
        key: rsa,
        parameters: None,
    };
    let certificate = self_signed(&pss, 5);
    let checks = Arc::new(Reported::default());
    let client = ClientConfig::builder(Arc::new(AnyChain))
        .extended_client_certificates(
            alloc::vec![extended(pss, alloc::vec![certificate], Vec::new())],
            checks.clone(),
        )
        .strict(true)
        .build()
        .expect("client");
    let (default, _) = identity(p256_key(9), 99);
    let server = ServerConfig::builder(alloc::vec![default])
        .client_auth(ClientAuth::Required(Arc::new(AnyChain)))
        .build()
        .expect("server");
    let mut client =
        Connection::client(Arc::new(client), Box::new(TestRng::new(1)), NOW).expect("starts");
    let mut server = Connection::server(Arc::new(server), Box::new(TestRng::new(2)));
    pump(&mut client, &mut server).expect("handshake");
    let check = checks.checks.lock().expect("lock")[0].1;
    assert!(check.valid && check.certificate_type, "{check:?}");
    assert_eq!(server.peer_certificates().len(), 1);
}
