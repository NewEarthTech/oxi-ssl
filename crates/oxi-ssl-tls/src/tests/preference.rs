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
fn the_server_s_order_passes_over_what_the_client_did_not_offer() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519};
    use SignatureScheme::{RsaPssRsaeSha256 as SHA256, RsaPssRsaeSha512 as SHA512};
    for versions in [TLS13, TLS12] {
        // The server's first group is not listed, and its tuple's other
        // one has no share: a HelloRetryRequest asks for it in TLS 1.3.
        let (_, _, group, _) = settled(
            p256_key(63),
            |c| {
                c.protocol_versions(versions)
                    .groups(&[X25519, Secp256r1])
                    .key_shares(&[X25519])
            },
            |s| {
                s.protocol_versions(versions)
                    .groups(&[Secp384r1, Secp256r1])
                    .server_preference(true)
            },
        );
        assert_eq!(group, Some(Secp256r1), "{versions:?}");
        let (.., scheme) = settled(
            rsa_key(2048),
            |c| c.protocol_versions(versions).signature_schemes(&[SHA256]),
            |s| {
                s.protocol_versions(versions)
                    .signature_schemes(&[SHA512, SHA256])
                    .server_preference(true)
            },
        );
        assert_eq!(scheme, Some(SHA256), "{versions:?}");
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

/// A certificate whose subject's DER is `len` bytes, from 300 to 60,000.
fn authority_named(len: usize) -> Certificate {
    let key = p256_key(70);
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let algorithm =
        Algorithm::for_key(key.algorithm(), Some(oxi_ssl_hash::Algorithm::Sha256)).expect("ECDSA");
    let named = |text: usize| {
        let name = Name::from_attributes([(
            oxi_ssl_x509::name::attribute::COMMON_NAME,
            oxi_ssl_x509::AttributeValue::Utf8("n".repeat(text)),
        )]);
        CertificateBuilder::new(1u64.into(), name.clone(), validity, name, &key.public_key())
            .sign_deterministic(&key, algorithm)
            .expect("signs")
    };
    // The name's DER is its text and a fixed head for texts of 256 to
    // 65,000 bytes or so, all of whose lengths take two bytes.
    let head = named(1000).subject().to_der().len() - 1000;
    let certificate = named(len - head);
    assert_eq!(certificate.subject().to_der().len(), len);
    certificate
}

#[test]
fn a_tls13_server_s_authorities_must_fit_beside_the_schemes_it_requests() {
    use SignatureScheme::EcdsaSecp256r1Sha256 as SCHEME;
    // The request's extension block holds the two extensions' heads, the
    // lists' lengths, and one scheme: 14 bytes besides the names, each
    // with its own 2-byte length.
    let room = 0xffff - 14;
    let names = |total: usize| {
        let big = authority_named(16_000);
        alloc::vec![
            big.clone(),
            big.clone(),
            big,
            authority_named(total - 3 * 16_002 - 2)
        ]
    };
    let (_, client_verifier) = identity(ml_dsa_key(66), 2);
    let server = |versions: &[ProtocolVersion], authorities: &[Certificate]| {
        ServerConfig::builder(alloc::vec![identity(p256_key(67), 1).0])
            .protocol_versions(versions)
            .client_signature_schemes(&[SCHEME])
            .client_auth(ClientAuth::Optional(client_verifier.clone()))
            .certificate_authorities(authorities)
            .build()
    };
    let over = names(room + 1);
    assert_eq!(server(TLS13, &over).err(), Some(Error::InvalidConfig));
    assert!(
        server(TLS12, &over).is_ok(),
        "TLS 1.2's list has 0xffff bytes"
    );
    let full = names(room);
    for versions in [TLS13, TLS12] {
        let pair = pair_with(
            p256_key(67),
            |c| c.protocol_versions(versions),
            |s| {
                s.protocol_versions(versions)
                    .client_signature_schemes(&[SCHEME])
                    .client_auth(ClientAuth::Optional(client_verifier.clone()))
                    .certificate_authorities(&full)
            },
        );
        let (mut client, mut server, _) = connect(pair, 635);
        pump(&mut client, &mut server).expect("handshake");
        let names = client
            .requested_certificate_authorities()
            .unwrap_or_default();
        assert_eq!(names.len(), 4, "{versions:?}");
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

/// A P-256 leaf under an authority whose key names secp192r1, a curve
/// oxi-ssl has no arithmetic for: the authority is a P-256 one with the
/// curve's identifier changed in its DER, which only `-strict` reads.
fn leaf_under_an_unlisted_curve() -> CertifiedKey {
    let authority = p256_key(71);
    let leaf = p256_key(72);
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
        Algorithm::for_key(authority.algorithm(), Some(oxi_ssl_hash::Algorithm::Sha256))
            .expect("ECDSA");
    let sign = |issuer: &str, subject: &str, key: &PrivateKey| {
        CertificateBuilder::new(
            2u64.into(),
            name(issuer),
            validity,
            name(subject),
            &key.public_key(),
        )
        .sign_deterministic(&authority, algorithm)
        .expect("signs")
    };
    let mut der = sign("root", "root", &authority).to_der().to_vec();
    // prime256v1 (1.2.840.10045.3.1.7) becomes secp192r1 (…3.1.1).
    let prime256v1 = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let at = der
        .windows(prime256v1.len())
        .position(|window| window == prime256v1)
        .expect("the curve's identifier");
    der[at + prime256v1.len() - 1] = 0x01;
    let root = Certificate::from_der(&der).expect("parses");
    CertifiedKey::new(alloc::vec![sign("root", "leaf", &leaf), root], leaf).expect("pair")
}

#[test]
fn strict_counts_an_ec_authority_on_an_unlisted_curve_as_uncovered() {
    let leaf = leaf_under_an_unlisted_curve();
    let verifier = alloc::sync::Arc::new(TrustExactly(leaf.chain()[0].clone()));
    for strict in [false, true] {
        let client = ClientConfig::builder(verifier.clone())
            .protocol_versions(TLS12)
            .signature_schemes(&[SignatureScheme::EcdsaSecp256r1Sha256])
            .groups(&[NamedGroup::Secp256r1, NamedGroup::X25519])
            .build()
            .expect("client config");
        let server = ServerConfig::builder(alloc::vec![leaf_under_an_unlisted_curve()])
            .protocol_versions(TLS12)
            .strict(strict)
            .build()
            .expect("server config");
        let pair = super::Pair {
            client: alloc::sync::Arc::new(client),
            server: alloc::sync::Arc::new(server),
            client_log: alloc::sync::Arc::default(),
            server_log: alloc::sync::Arc::default(),
        };
        let (mut client, mut server, _) = connect(pair, 650);
        let result = pump(&mut client, &mut server);
        let expected = if strict {
            Err(Error::NoCommonCipherSuite)
        } else {
            Ok(())
        };
        assert_eq!(result, expected, "{strict}");
    }
}
