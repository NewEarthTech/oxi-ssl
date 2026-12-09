//! Whose order picks what both sides take (`s_server -serverpref`), the
//! ChaCha20 exception (`-prioritize_chacha`), the schemes of client
//! authentication (`-client_sigalgs`), the certificate authorities a
//! CertificateRequest names (and `-no_ca_names`, which names none), and
//! `-strict`'s hold on a TLS 1.2 chain, each as the oracle showed them.

use alloc::vec::Vec;

use oxi_ssl_asn1::DateTime;
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_pkey::ec;
use oxi_ssl_x509::{Algorithm, Certificate, CertificateBuilder, Name, Validity};

use super::tls12::TLS12;
use super::{TrustExactly, connect, identity, ml_dsa_key, p256_key, pair_with, pump, rsa_key};
use crate::test_support::TestRng;
use crate::{
    CertifiedKey, CipherSuite, ClientAuth, ClientConfig, Error, NamedGroup, ProtocolVersion,
    ServerConfig, ServerConfigBuilder, SignatureScheme, Tls12CipherSuite,
};

const TLS13: &[ProtocolVersion] = &[ProtocolVersion::Tls13];

/// The suite a handshake settles, a TLS 1.3 one for `versions` TLS 1.3.
fn settled(
    key: PrivateKey,
    client: impl FnOnce(crate::ClientConfigBuilder) -> crate::ClientConfigBuilder,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> (
    Option<CipherSuite>,
    Option<Tls12CipherSuite>,
    Option<NamedGroup>,
    Option<SignatureScheme>,
) {
    let (mut client, mut server, _) = connect(pair_with(key, client, server), 600);
    pump(&mut client, &mut server).expect("handshake");
    (
        client.cipher_suite(),
        client.tls12_cipher_suite(),
        client.group(),
        client.peer_signature_scheme(),
    )
}

#[test]
fn the_order_followed_picks_the_tls13_suite() {
    use CipherSuite::{
        Aes128GcmSha256 as A128, Aes256GcmSha384 as A256, ChaCha20Poly1305Sha256 as CHACHA,
    };
    let server_list = [A128, A256, CHACHA];
    for (offered, preference, chacha, chosen) in [
        (&[A256, CHACHA][..], None, false, A256),
        (&[CHACHA, A256], None, false, A256),
        (&[CHACHA, A256], Some(false), false, CHACHA),
        (&[CHACHA, A256, A128], Some(true), false, A128),
        (&[CHACHA, A256], Some(true), true, CHACHA),
        (&[A256, CHACHA], Some(true), true, A256),
        // Without the server's order, the client's already picks.
        (&[A256, CHACHA], Some(false), true, A256),
    ] {
        let (suite, ..) = settled(
            ml_dsa_key(60),
            |c| c.protocol_versions(TLS13).cipher_suites(offered),
            |s| {
                let s = s.cipher_suites(&server_list).prioritize_chacha(chacha);
                match preference {
                    Some(on) => s.server_preference(on),
                    None => s,
                }
            },
        );
        assert_eq!(suite, Some(chosen), "{offered:?} {preference:?} {chacha}");
    }
}

#[test]
fn the_order_followed_picks_the_tls12_suite() {
    use Tls12CipherSuite::{
        EcdheEcdsaAes128GcmSha256 as A128, EcdheEcdsaAes256GcmSha384 as A256,
        EcdheEcdsaChaCha20Poly1305 as CHACHA,
    };
    let server_list = [A128, A256, CHACHA];
    for (offered, preference, chacha, chosen) in [
        (&[CHACHA, A256][..], None, false, A256),
        (&[CHACHA, A256], Some(false), false, CHACHA),
        (&[CHACHA, A256, A128], Some(true), false, A128),
        (&[CHACHA, A256, A128], Some(true), true, CHACHA),
        (&[A256, CHACHA], Some(true), true, A256),
    ] {
        let (_, suite, ..) = settled(
            p256_key(61),
            |c| c.protocol_versions(TLS12).tls12_cipher_suites(offered),
            |s| {
                let s = s
                    .protocol_versions(TLS12)
                    .tls12_cipher_suites(&server_list)
                    .prioritize_chacha(chacha);
                match preference {
                    Some(on) => s.server_preference(on),
                    None => s,
                }
            },
        );
        assert_eq!(suite, Some(chosen), "{offered:?} {preference:?} {chacha}");
    }
}

#[test]
fn the_order_followed_picks_the_group_in_each_version() {
    use NamedGroup::{Secp256r1, X25519};
    for (versions, shares) in [(TLS13, &[X25519, Secp256r1][..]), (TLS12, &[X25519][..])] {
        for (preference, chosen) in [
            (None, X25519),
            (Some(false), X25519),
            (Some(true), Secp256r1),
        ] {
            let (_, _, group, _) = settled(
                p256_key(62),
                |c| {
                    c.protocol_versions(versions)
                        .groups(&[X25519, Secp256r1])
                        .key_shares(shares)
                },
                |s| {
                    let s = s.protocol_versions(versions).groups(&[Secp256r1, X25519]);
                    match preference {
                        Some(on) => s.server_preference(on),
                        None => s,
                    }
                },
            );
            assert_eq!(group, Some(chosen), "{versions:?} {preference:?}");
        }
    }
}

#[test]
fn the_order_followed_picks_the_signature_scheme_in_each_version() {
    use SignatureScheme::{RsaPssRsaeSha256 as SHA256, RsaPssRsaeSha512 as SHA512};
    for versions in [TLS13, TLS12] {
        for (preference, chosen) in [(None, SHA256), (Some(false), SHA256), (Some(true), SHA512)] {
            let (.., scheme) = settled(
                rsa_key(2048),
                |c| {
                    c.protocol_versions(versions)
                        .signature_schemes(&[SHA256, SHA512])
                },
                |s| {
                    let s = s
                        .protocol_versions(versions)
                        .signature_schemes(&[SHA512, SHA256]);
                    match preference {
                        Some(on) => s.server_preference(on),
                        None => s,
                    }
                },
            );
            assert_eq!(scheme, Some(chosen), "{versions:?} {preference:?}");
        }
    }
}

#[test]
fn client_signature_schemes_name_the_request_and_hold_the_client() {
    for versions in [TLS13, TLS12] {
        let (client_certified, client_verifier) = identity(p256_key(63), 2);
        let pair = pair_with(
            p256_key(64),
            |c| {
                c.protocol_versions(versions)
                    .client_certificate(client_certified)
            },
            |s| {
                s.protocol_versions(versions)
                    .client_auth(ClientAuth::Optional(client_verifier))
                    .client_signature_schemes(&[
                        SignatureScheme::Ed25519,
                        SignatureScheme::EcdsaSecp256r1Sha256,
                    ])
            },
        );
        let (mut client, mut server, _) = connect(pair, 610);
        pump(&mut client, &mut server).expect("handshake");
        assert_eq!(
            client.requested_signature_schemes(),
            Some(&[0x0807, 0x0403][..])
        );
        assert_eq!(
            server.peer_signature_scheme(),
            Some(SignatureScheme::EcdsaSecp256r1Sha256)
        );
        if versions == TLS12 {
            assert_eq!(
                client.requested_certificate_types(),
                Some(&[64][..]),
                "ECDSA alone"
            );
        }
        // A client held to schemes its key cannot sign with sends none.
        let (client_certified, client_verifier) = identity(p256_key(63), 2);
        let pair = pair_with(
            p256_key(64),
            |c| {
                c.protocol_versions(versions)
                    .client_certificate(client_certified)
                    .client_signature_schemes(&[SignatureScheme::Ed25519])
            },
            |s| {
                s.protocol_versions(versions)
                    .client_auth(ClientAuth::Optional(client_verifier))
            },
        );
        let (mut client, mut server, _) = connect(pair, 620);
        pump(&mut client, &mut server).expect("handshake");
        assert!(server.peer_certificates().is_empty(), "{versions:?}");
    }
}

#[test]
fn a_request_names_the_certificate_authorities_given() {
    let authority = super::self_signed(&ml_dsa_key(65), 9);
    for versions in [TLS13, TLS12] {
        for named in [true, false] {
            let (_, client_verifier) = identity(ml_dsa_key(66), 2);
            let pair = pair_with(
                p256_key(67),
                |c| c.protocol_versions(versions),
                |s| {
                    let s = s
                        .protocol_versions(versions)
                        .client_auth(ClientAuth::Optional(client_verifier));
                    if named {
                        s.certificate_authorities(core::slice::from_ref(&authority))
                    } else {
                        s
                    }
                },
            );
            let (mut client, mut server, _) = connect(pair, 630);
            pump(&mut client, &mut server).expect("handshake");
            let names = client
                .requested_certificate_authorities()
                .unwrap_or_default();
            let expected: Vec<Vec<u8>> = if named {
                alloc::vec![authority.subject().to_der()]
            } else {
                Vec::new()
            };
            assert_eq!(names, &expected[..], "{versions:?} {named}");
            assert_eq!(server.requested_certificate_authorities(), None);
        }
    }
}

/// A P-256 leaf signed with ECDSA and SHA-384 by a P-384 authority, which
/// a client of `ecdsa_secp256r1_sha256` and P-256 alone does not cover.
fn chained_leaf() -> CertifiedKey {
    let authority = PrivateKey::from(
        ec::PrivateKey::generate(ec::Curve::P384, &mut TestRng::new(68)).expect("key"),
    );
    let leaf = p256_key(69);
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let name = |text: &str| {
        Name::from_attributes([(
            oxi_ssl_x509::name::attribute::COMMON_NAME,
            oxi_ssl_x509::AttributeValue::Utf8(text.into()),
        )])
    };
    let algorithm =
        Algorithm::for_key(authority.algorithm(), Some(oxi_ssl_hash::Algorithm::Sha384))
            .expect("ECDSA");
    let root: Certificate = CertificateBuilder::new(
        1u64.into(),
        name("root"),
        validity,
        name("root"),
        &authority.public_key(),
    )
    .sign_deterministic(&authority, algorithm)
    .expect("signs");
    let certificate = CertificateBuilder::new(
        2u64.into(),
        name("root"),
        validity,
        name("leaf"),
        &leaf.public_key(),
    )
    .sign_deterministic(&authority, algorithm)
    .expect("signs");
    CertifiedKey::new(alloc::vec![certificate, root], leaf).expect("pair")
}

#[test]
fn strict_holds_a_tls12_chain_to_the_client_s_lists() {
    let verifier = alloc::sync::Arc::new(TrustExactly(chained_leaf().chain()[0].clone()));
    for (versions, strict, schemes, groups, works) in [
        (
            TLS12,
            false,
            &[SignatureScheme::EcdsaSecp256r1Sha256][..],
            &[NamedGroup::Secp256r1][..],
            true,
        ),
        (
            TLS12,
            true,
            &[SignatureScheme::EcdsaSecp256r1Sha256],
            &[NamedGroup::Secp256r1],
            false,
        ),
        (
            TLS12,
            true,
            &[
                SignatureScheme::EcdsaSecp256r1Sha256,
                SignatureScheme::EcdsaSecp384r1Sha384,
            ],
            &[NamedGroup::Secp256r1],
            false,
        ),
        (
            TLS12,
            true,
            &[
                SignatureScheme::EcdsaSecp256r1Sha256,
                SignatureScheme::EcdsaSecp384r1Sha384,
            ],
            &[NamedGroup::Secp256r1, NamedGroup::Secp384r1],
            true,
        ),
        // The curves listed, the signatures not.
        (
            TLS12,
            true,
            &[SignatureScheme::EcdsaSecp256r1Sha256],
            &[NamedGroup::Secp256r1, NamedGroup::Secp384r1],
            false,
        ),
        (
            TLS13,
            true,
            &[SignatureScheme::EcdsaSecp256r1Sha256],
            &[NamedGroup::Secp256r1],
            true,
        ),
    ] {
        let client = ClientConfig::builder(verifier.clone())
            .protocol_versions(versions)
            .signature_schemes(schemes)
            .groups(groups)
            .key_shares(&groups[..1])
            .build()
            .expect("client config");
        let server = ServerConfig::builder(alloc::vec![chained_leaf()])
            .protocol_versions(versions)
            .strict(strict)
            .build()
            .expect("server config");
        let pair = super::Pair {
            client: alloc::sync::Arc::new(client),
            server: alloc::sync::Arc::new(server),
            client_log: alloc::sync::Arc::default(),
            server_log: alloc::sync::Arc::default(),
        };
        let (mut client, mut server, _) = connect(pair, 640);
        let result = pump(&mut client, &mut server);
        assert_eq!(
            result.is_ok(),
            works,
            "{versions:?} {strict} {schemes:?} {groups:?}: {result:?}"
        );
        if !works {
            assert_eq!(result, Err(Error::NoCommonCipherSuite));
        }
    }
}
