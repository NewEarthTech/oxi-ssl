//! TLS 1.2 handshakes over memory: every suite, group, and key, version
//! negotiation and its downgrade checks, the extended master secret and
//! encrypt-then-MAC, client authentication, and data both ways.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{Lines, NOW, Pair, connect, ed25519_key, identity, p256_key, pair_with, pump, rsa_key};
use crate::test_support::TestRng;
use crate::{
    ClientAuth, ClientConfig, Connection, Error, ExternalPsk, NamedGroup, ProtocolVersion,
    ServerConfig, SignatureScheme, Tls12Authentication, Tls12CipherSuite,
};

pub(crate) const TLS12: &[ProtocolVersion] = &[ProtocolVersion::Tls12];
pub(crate) const BOTH: &[ProtocolVersion] = &[ProtocolVersion::Tls13, ProtocolVersion::Tls12];

/// A server key for `suite`: P-256 for the ECDSA suites and the PSK ones,
/// which present none, RSA-2048 under rsaEncryption for the RSA ones.
pub(crate) fn key_for(suite: Tls12CipherSuite) -> oxi_ssl_pkcs::PrivateKey {
    match suite.authentication() {
        Tls12Authentication::Rsa => rsa_key(2048),
        _ => p256_key(40),
    }
}

/// The pre-shared key the PSK suites' tests share.
pub(crate) fn test_psk() -> ExternalPsk {
    ExternalPsk::new(b"Client_identity", &[0x5c; 16]).expect("a key")
}

/// A client of `client` versions and a server of TLS 1.2 alone, both
/// offering only `suite`, and both holding [`test_psk`].
pub(crate) fn pair12(suite: Tls12CipherSuite, client: &[ProtocolVersion]) -> Pair {
    pair_with(
        key_for(suite),
        |c| {
            c.protocol_versions(client)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
        },
        |s| {
            s.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
        },
    )
}

pub(crate) fn handshake(pair: Pair) -> (Connection, Connection, Pair) {
    let (mut client, mut server, pair) = connect(pair, 20);
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected(), "client: {:?}", client.error());
    assert!(server.is_connected(), "server: {:?}", server.error());
    (client, server, pair)
}

/// Sends `data` from `from` to `to` and reads it back.
pub(crate) fn carry(from: &mut Connection, to: &mut Connection, data: &[u8]) -> Vec<u8> {
    from.send(data).expect("sends");
    to.receive(&from.take_output(), NOW).expect("receives");
    let mut out = alloc::vec![0u8; data.len() + 1];
    let mut len = 0;
    while to.readable() > 0 {
        len += to.read(&mut out[len..]);
    }
    out.truncate(len);
    out
}

#[test]
fn every_suite_completes_a_handshake_and_carries_data_both_ways() {
    for &suite in Tls12CipherSuite::ALL {
        for client_versions in [TLS12, BOTH] {
            let (mut client, mut server, pair) = handshake(pair12(suite, client_versions));
            for side in [&client, &server] {
                assert_eq!(side.protocol_version(), Some(ProtocolVersion::Tls12));
                assert_eq!(side.tls12_cipher_suite(), Some(suite));
                assert_eq!(side.cipher_suite(), None);
                assert!(side.extended_master_secret(), "{suite:?}");
                assert_eq!(side.encrypt_then_mac(), suite.is_cbc(), "{suite:?}");
            }
            let message = b"one record of application data";
            assert_eq!(carry(&mut client, &mut server, message), message);
            assert_eq!(carry(&mut server, &mut client, message), message);
            let lines = pair.client_log.sorted();
            assert_eq!(lines, pair.server_log.sorted(), "{suite:?}");
            assert_eq!(lines.len(), 1);
            assert!(lines[0].starts_with("CLIENT_RANDOM "), "{}", lines[0]);
        }
    }
}

#[test]
fn every_tls_1_2_group_completes_a_handshake() {
    for group in [
        NamedGroup::X25519,
        NamedGroup::X448,
        NamedGroup::Secp256r1,
        NamedGroup::Secp384r1,
        NamedGroup::Secp521r1,
    ] {
        // The client lists P-256 too, the curve of the server's key.
        let mut groups = alloc::vec![group];
        if group != NamedGroup::Secp256r1 {
            groups.push(NamedGroup::Secp256r1);
        }
        let pair = pair_with(
            p256_key(41),
            |c| c.protocol_versions(TLS12).groups(&groups),
            |s| s.protocol_versions(TLS12).groups(&[group]),
        );
        let (client, server, _) = handshake(pair);
        assert_eq!(client.group(), Some(group), "{group}");
        assert_eq!(server.group(), Some(group), "{group}");
    }
}

#[test]
fn ecdsa_ed25519_ed448_and_rsa_keys_sign_the_server_key_exchange() {
    use crate::SignatureScheme as S;
    let ed448 =
        oxi_ssl_pkcs::PrivateKey::from(oxi_ssl_pkey::ed448::SigningKey::from_seed(&[9; 57]));
    for (key, suite, scheme) in [
        (
            p256_key(42),
            Tls12CipherSuite::EcdheEcdsaAes128GcmSha256,
            S::EcdsaSecp256r1Sha256,
        ),
        (
            ed25519_key(43),
            Tls12CipherSuite::EcdheEcdsaAes256GcmSha384,
            S::Ed25519,
        ),
        (
            ed448,
            Tls12CipherSuite::EcdheEcdsaChaCha20Poly1305,
            S::Ed448,
        ),
        (
            rsa_key(2048),
            Tls12CipherSuite::EcdheRsaAes128GcmSha256,
            S::RsaPssRsaeSha256,
        ),
    ] {
        let pair = pair_with(
            key,
            |c| c.protocol_versions(TLS12),
            |s| s.tls12_cipher_suites(&[suite]),
        );
        let (client, server, _) = handshake(pair);
        assert_eq!(client.peer_signature_scheme(), Some(scheme), "{suite:?}");
        assert_eq!(server.signature_scheme(), Some(scheme), "{suite:?}");
        assert_eq!(client.peer_certificates().len(), 1);
    }
}

#[test]
fn rsa_pkcs1_signs_when_the_client_offers_nothing_else_and_sha1_never() {
    use crate::SignatureScheme as S;
    let pair = pair_with(
        rsa_key(2048),
        |c| {
            c.protocol_versions(TLS12)
                .signature_schemes(&[S::RsaPkcs1Sha384])
        },
        |s| s,
    );
    let (client, _, _) = handshake(pair);
    assert_eq!(client.peer_signature_scheme(), Some(S::RsaPkcs1Sha384));
    // rsa_pkcs1_sha1 is not a scheme a configuration takes.
    let (certified, verifier) = identity(rsa_key(2048), 1);
    let _ = certified;
    assert_eq!(
        ClientConfig::builder(verifier)
            .signature_schemes(&[S::RsaPkcs1Sha1])
            .build()
            .err(),
        Some(Error::InvalidConfig)
    );
}

#[test]
fn the_server_takes_the_highest_version_both_offer() {
    let cases = [
        (BOTH, BOTH, Some(ProtocolVersion::Tls13)),
        (BOTH, TLS12, Some(ProtocolVersion::Tls12)),
        (TLS12, BOTH, Some(ProtocolVersion::Tls12)),
        (TLS12, TLS12, Some(ProtocolVersion::Tls12)),
        (&[ProtocolVersion::Tls13][..], TLS12, None),
        (TLS12, &[ProtocolVersion::Tls13][..], None),
    ];
    for (client_versions, server_versions, expected) in cases {
        let pair = pair_with(
            p256_key(44),
            |c| c.protocol_versions(client_versions),
            |s| s.protocol_versions(server_versions),
        );
        let (mut client, mut server, _) = connect(pair, 21);
        let result = pump(&mut client, &mut server);
        match expected {
            Some(version) => {
                assert_eq!(result, Ok(()), "{client_versions:?} {server_versions:?}");
                assert_eq!(client.protocol_version(), Some(version));
                assert_eq!(server.protocol_version(), Some(version));
            }
            None => assert_eq!(
                result,
                Err(Error::NoCommonVersion),
                "{client_versions:?} {server_versions:?}"
            ),
        }
    }
}

#[test]
fn a_server_of_tls_1_3_sets_the_downgrade_sentinel_and_one_of_tls_1_2_does_not() {
    for (server_versions, sentinel) in [(BOTH, true), (TLS12, false)] {
        let pair = pair_with(
            p256_key(45),
            |c| c.protocol_versions(TLS12),
            |s| s.protocol_versions(server_versions),
        );
        let (mut client, mut server, _) = connect(pair, 22);
        server.receive(&client.take_output(), NOW).expect("answers");
        let flight = server.take_output();
        // The ServerHello's random sits after the record header (5), the
        // message header (4), and legacy_version (2).
        let tail = &flight[5 + 4 + 2 + 24..5 + 4 + 2 + 32];
        assert_eq!(tail == b"DOWNGRD\x01", sentinel, "{server_versions:?}");
        client
            .receive(&flight, NOW)
            .expect("a client of TLS 1.2 takes it");
    }
}

#[test]
fn extended_master_secret_and_encrypt_then_mac_need_both_sides() {
    let suite = Tls12CipherSuite::EcdheEcdsaAes128CbcSha256;
    for client_on in [false, true] {
        for server_on in [false, true] {
            let pair = pair_with(
                key_for(suite),
                |c| {
                    c.protocol_versions(TLS12)
                        .tls12_cipher_suites(&[suite])
                        .extended_master_secret(client_on)
                        .encrypt_then_mac(client_on)
                },
                |s| {
                    s.extended_master_secret(server_on)
                        .encrypt_then_mac(server_on)
                },
            );
            let (mut client, mut server, pair) = handshake(pair);
            let both = client_on && server_on;
            for side in [&client, &server] {
                assert_eq!(side.extended_master_secret(), both);
                assert_eq!(side.encrypt_then_mac(), both);
            }
            assert_eq!(carry(&mut client, &mut server, b"x"), b"x");
            assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
        }
    }
}

#[test]
fn client_authentication_with_each_key_and_without_a_certificate() {
    for (client_key, required) in [
        (Some(p256_key(46)), true),
        (Some(ed25519_key(47)), false),
        (Some(rsa_key(2048)), true),
        (None, false),
    ] {
        let expect_certificate = client_key.is_some();
        let (client_identity, trusts_client) = match client_key {
            Some(key) => {
                let (certified, verifier) = identity(key, 7);
                (Some(certified), verifier)
            }
            None => {
                let (_, verifier) = identity(p256_key(48), 8);
                (None, verifier)
            }
        };
        let auth = if required {
            ClientAuth::Required(trusts_client)
        } else {
            ClientAuth::Optional(trusts_client)
        };
        let pair = pair_with(
            p256_key(49),
            |c| {
                let c = c.protocol_versions(TLS12);
                match client_identity {
                    Some(certified) => c.client_certificate(certified),
                    None => c,
                }
            },
            |s| s.client_auth(auth),
        );
        let (client, server, _) = handshake(pair);
        assert_eq!(
            server.peer_certificates().len(),
            usize::from(expect_certificate)
        );
        assert_eq!(client.signature_scheme().is_some(), expect_certificate);
        assert_eq!(server.peer_signature_scheme(), client.signature_scheme());
    }
}

#[test]
fn a_client_reports_the_schemes_and_types_the_certificate_request_named() {
    // The TLS 1.2 server names the configured schemes TLS 1.2 can use, and
    // the rsa_sign and ecdsa_sign types.
    let schemes = [
        SignatureScheme::MlDsa44,
        SignatureScheme::EcdsaSecp256r1Sha256,
        SignatureScheme::RsaPssRsaeSha256,
    ];
    let (certified, verifier) = identity(p256_key(46), 7);
    let pair = pair_with(
        p256_key(49),
        |c| c.protocol_versions(TLS12).client_certificate(certified),
        |s| {
            s.client_auth(ClientAuth::Required(verifier))
                .signature_schemes(&schemes)
        },
    );
    let (client, server, _) = handshake(pair);
    let codes = [
        SignatureScheme::EcdsaSecp256r1Sha256.code(),
        SignatureScheme::RsaPssRsaeSha256.code(),
    ];
    assert_eq!(client.requested_signature_schemes(), Some(&codes[..]));
    assert_eq!(client.requested_certificate_types(), Some(&[1u8, 64][..]));
    assert_eq!(server.requested_signature_schemes(), None);
    assert_eq!(server.requested_certificate_types(), None);
}

#[test]
fn a_required_client_certificate_that_is_missing_is_handshake_failure() {
    let (_, trusts) = identity(p256_key(50), 9);
    let pair = pair_with(
        p256_key(51),
        |c| c.protocol_versions(TLS12),
        |s| s.client_auth(ClientAuth::Required(trusts)),
    );
    let (mut client, mut server, _) = connect(pair, 23);
    assert_eq!(pump(&mut client, &mut server), Err(Error::NoCertificate));
    assert_eq!(
        Error::NoCertificate.alert(),
        crate::AlertDescription::HandshakeFailure
    );
}

#[test]
fn a_mebibyte_each_way_and_close_notify() {
    let suite = Tls12CipherSuite::EcdheRsaAes256CbcSha384;
    let (mut client, mut server, _) = handshake(pair12(suite, BOTH));
    let data: Vec<u8> = (0..1u32 << 20).map(|i| (i * 7 + i / 255) as u8).collect();
    assert_eq!(carry(&mut client, &mut server, &data), data);
    assert_eq!(carry(&mut server, &mut client, &data), data);
    client.close().expect("closes");
    server
        .receive(&client.take_output(), NOW)
        .expect("close_notify");
    assert!(server.peer_closed());
}

#[test]
fn both_sides_export_the_same_keying_material_and_refuse_a_key_update() {
    let (mut client, mut server, _) =
        handshake(pair12(Tls12CipherSuite::EcdheEcdsaAes128GcmSha256, TLS12));
    let mut ours = [0u8; 40];
    let mut theirs = [0u8; 40];
    client
        .export_keying_material(b"EXPORTER-test", Some(b"ctx"), &mut ours)
        .expect("exports");
    server
        .export_keying_material(b"EXPORTER-test", Some(b"ctx"), &mut theirs)
        .expect("exports");
    assert_eq!(ours, theirs);
    assert_eq!(client.update_keys(true), Err(Error::KeyUpdateUnavailable));
    assert!(client.is_connected(), "the refusal ends nothing");
    assert_eq!(
        server.request_client_certificate(),
        Err(Error::PostHandshakeAuthUnavailable)
    );
}

#[test]
fn a_certificate_of_the_wrong_kind_for_the_suite_is_never_chosen() {
    // An ECDSA server offered only RSA suites has no suite in common.
    let pair = pair_with(
        p256_key(52),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[Tls12CipherSuite::EcdheRsaAes128GcmSha256])
        },
        |s| s,
    );
    let (mut client, mut server, _) = connect(pair, 24);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::NoCommonCipherSuite)
    );
    // An ECDSA certificate whose curve the client does not list is not
    // presented (RFC 8422 §5.3).
    let pair = pair_with(
        p256_key(53),
        |c| c.protocol_versions(TLS12).groups(&[NamedGroup::X25519]),
        |s| s,
    );
    let (mut client, mut server, _) = connect(pair, 25);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::NoCommonCipherSuite)
    );
}

#[test]
fn the_server_picks_the_suite_in_its_order_and_the_group_in_the_clients() {
    // Where OpenSSL's server follows the client's order: by default the
    // server's puts ChaCha20-Poly1305 first, and a configuration may set
    // another.
    let cbc = Tls12CipherSuite::EcdheEcdsaAes128CbcSha;
    let gcm = Tls12CipherSuite::EcdheEcdsaAes256GcmSha384;
    let chacha = Tls12CipherSuite::EcdheEcdsaChaCha20Poly1305;
    for (offered, server, chosen) in [
        (&[cbc, gcm][..], None, gcm),
        (&[gcm, cbc, chacha][..], None, chacha),
        (&[gcm, chacha][..], Some(&[gcm, cbc, chacha][..]), gcm),
        (&[chacha, gcm, cbc][..], Some(&[cbc, gcm][..]), cbc),
    ] {
        let pair = pair_with(
            p256_key(54),
            |c| {
                c.protocol_versions(TLS12)
                    .tls12_cipher_suites(offered)
                    .groups(&[
                        NamedGroup::Secp384r1,
                        NamedGroup::X25519,
                        NamedGroup::Secp256r1,
                    ])
            },
            |s| match server {
                Some(suites) => s.tls12_cipher_suites(suites),
                None => s,
            },
        );
        let (client, _, _) = handshake(pair);
        assert_eq!(client.tls12_cipher_suite(), Some(chosen), "{offered:?}");
        assert_eq!(client.group(), Some(NamedGroup::Secp384r1));
    }
}

#[test]
fn configurations_without_tls_1_2_suites_are_refused() {
    let (certified, verifier) = identity(p256_key(55), 1);
    assert_eq!(
        ClientConfig::builder(Arc::clone(&verifier))
            .tls12_cipher_suites(&[])
            .build()
            .err(),
        Some(Error::InvalidConfig)
    );
    assert!(
        ClientConfig::builder(Arc::clone(&verifier))
            .tls12_cipher_suites(&[])
            .protocol_versions(&[ProtocolVersion::Tls13])
            .build()
            .is_ok()
    );
    assert_eq!(
        ServerConfig::builder(alloc::vec![certified])
            .protocol_versions(&[])
            .build()
            .err(),
        Some(Error::InvalidConfig)
    );
    let _ = (Lines::default(), TestRng::new(0));
}

#[test]
fn the_extended_master_secret_changes_the_master_secret() {
    let lines = |on: bool| {
        let pair = pair_with(
            p256_key(56),
            |c| c.protocol_versions(TLS12).extended_master_secret(on),
            |s| s.extended_master_secret(on),
        );
        let (_, _, pair) = handshake(pair);
        let line = pair.client_log.sorted().pop().expect("CLIENT_RANDOM");
        let fields: Vec<String> = line.split(' ').map(String::from).collect();
        (fields[1].clone(), fields[2].clone())
    };
    let (random_on, master_on) = lines(true);
    let (random_off, master_off) = lines(false);
    assert_eq!(random_on, random_off, "the same seeds, the same randoms");
    assert_ne!(master_on, master_off);
}

#[test]
fn a_p384_client_key_signs_with_the_servers_first_ecdsa_scheme() {
    // TLS 1.2 ties no ECDSA scheme to a curve (RFC 5246 §7.4.1.4.1), and
    // OpenSSL's client takes the server's first one it can sign with.
    let key = oxi_ssl_pkcs::PrivateKey::from(
        oxi_ssl_pkey::ec::PrivateKey::generate(
            oxi_ssl_pkey::ec::Curve::P384,
            &mut TestRng::new(57),
        )
        .expect("key"),
    );
    let (certified, trusts) = identity(key, 9);
    let pair = pair_with(
        p256_key(58),
        |c| c.protocol_versions(TLS12).client_certificate(certified),
        |s| s.client_auth(ClientAuth::Required(trusts)),
    );
    let (client, server, _) = handshake(pair);
    assert_eq!(
        server.peer_signature_scheme(),
        Some(crate::SignatureScheme::EcdsaSecp256r1Sha256)
    );
    assert_eq!(client.signature_scheme(), server.peer_signature_scheme());
}

#[test]
fn the_server_takes_only_groups_it_allows_in_the_clients_order() {
    let pair = pair_with(
        p256_key(59),
        |c| {
            c.protocol_versions(TLS12).groups(&[
                NamedGroup::X25519,
                NamedGroup::Secp384r1,
                NamedGroup::Secp256r1,
            ])
        },
        |s| s.groups(&[NamedGroup::Secp256r1, NamedGroup::Secp384r1]),
    );
    let (client, server, _) = handshake(pair);
    assert_eq!(client.group(), Some(NamedGroup::Secp384r1));
    assert_eq!(server.group(), Some(NamedGroup::Secp384r1));
    // No group in common: handshake_failure.
    let pair = pair_with(
        p256_key(60),
        |c| {
            c.protocol_versions(TLS12)
                .groups(&[NamedGroup::X448, NamedGroup::Secp256r1])
        },
        |s| s.groups(&[NamedGroup::X25519]),
    );
    let (mut client, mut server, _) = connect(pair, 26);
    assert_eq!(pump(&mut client, &mut server), Err(Error::NoCommonGroup));
}

#[test]
fn the_server_takes_only_suites_it_allows() {
    let pair = pair_with(
        p256_key(61),
        |c| {
            c.protocol_versions(TLS12).tls12_cipher_suites(&[
                Tls12CipherSuite::EcdheEcdsaAes256GcmSha384,
                Tls12CipherSuite::EcdheEcdsaAes128GcmSha256,
            ])
        },
        |s| s.tls12_cipher_suites(&[Tls12CipherSuite::EcdheEcdsaAes128GcmSha256]),
    );
    let (client, _, _) = handshake(pair);
    assert_eq!(
        client.tls12_cipher_suite(),
        Some(Tls12CipherSuite::EcdheEcdsaAes128GcmSha256)
    );
}
