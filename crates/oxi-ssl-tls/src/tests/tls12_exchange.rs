//! The refusals of TLS 1.2's RSA and pre-shared-key key exchanges, of
//! AES-CCM records, and of a `session_ticket` the client did not ask for;
//! and the RSA pre-master secret read without an oracle: every malformed
//! one fails at the client's Finished, as a wrong one does.

use alloc::vec::Vec;

use oxi_ssl_pkcs::PrivateKey;

use super::refusals::{find, record, records, rewrite_server_hello};
use super::tls12::{TLS12, key_for, test_psk};
use super::{NOW, Pair, connect, p256_key, pair_with, pump, rsa_key};
use crate::extension::SESSION_TICKET;
use crate::message::kind;
use crate::{Connection, Error, ExternalPsk, Tls12CipherSuite};

/// A client and a server of TLS 1.2 alone, both offering only `suite`, the
/// server with `key`, and both holding the test PSK unless `psk` is false.
fn pair_for(suite: Tls12CipherSuite, key: PrivateKey, psk: bool) -> Pair {
    pair_with(
        key,
        |c| {
            let c = c.protocol_versions(TLS12).tls12_cipher_suites(&[suite]);
            if psk { c.psk(test_psk()) } else { c }
        },
        |s| {
            let s = s.protocol_versions(TLS12).tls12_cipher_suites(&[suite]);
            if psk { s.psk(test_psk()) } else { s }
        },
    )
}

/// Replaces the message of the record at `index` of `flight` with
/// `message`, keeping the others.
fn replace_record(flight: &[u8], index: usize, message: &[u8]) -> Vec<u8> {
    records(flight)
        .into_iter()
        .enumerate()
        .flat_map(|(at, (content_type, fragment))| {
            record(content_type, if at == index { message } else { &fragment })
        })
        .collect()
}

/// Puts `message` in a record of its own before the record at `index`.
fn insert_message(flight: &[u8], index: usize, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (at, (content_type, fragment)) in records(flight).into_iter().enumerate() {
        if at == index {
            out.extend(record(22, message));
        }
        out.extend(record(content_type, &fragment));
    }
    out
}

/// The handshake message types of `flight`'s records, in order.
fn kinds(flight: &[u8]) -> Vec<u8> {
    records(flight)
        .iter()
        .map(|(_, message)| message[0])
        .collect()
}

/// The server's first flight for `pair`, and the client waiting for it.
fn first_flight(pair: Pair, seed: u64) -> (crate::Connection, Vec<u8>) {
    let (mut client, mut server, _) = connect(pair, seed);
    server.receive(&client.take_output(), NOW).expect("hello");
    (client, server.take_output())
}

#[test]
fn rsa_key_exchange_takes_only_an_rsa_encryption_key() {
    // A key under RSASSA-PSS signs ECDHE_RSA's share but cannot decrypt.
    let PrivateKey::Rsa(rsa) = rsa_key(2048) else {
        unreachable!("an rsaEncryption key")
    };
    let pss = oxi_ssl_pkcs::PublicKey::RsaPss {
        key: rsa.public_key().clone(),
        parameters: None,
    };
    let plain = oxi_ssl_pkcs::PublicKey::Rsa(rsa.public_key().clone());
    for suite in [
        Tls12CipherSuite::RsaAes128GcmSha256,
        Tls12CipherSuite::RsaPskAes128CbcSha,
    ] {
        assert!(!suite.takes_certificate(&pss), "{suite:?}");
        assert!(suite.takes_certificate(&plain), "{suite:?}");
    }
    assert!(Tls12CipherSuite::EcdheRsaAes128GcmSha256.takes_certificate(&pss));
    assert!(!Tls12CipherSuite::PskAes128GcmSha256.takes_certificate(&plain));

    // A client sent an ECDSA certificate for RSA key exchange refuses it
    // before checking the chain.
    let rsa_suite = Tls12CipherSuite::RsaAes128GcmSha256;
    let (mut client, flight) = first_flight(pair_for(rsa_suite, key_for(rsa_suite), false), 201);
    let ecdsa_suite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
    let (_, ecdsa_flight) = first_flight(pair_for(ecdsa_suite, key_for(ecdsa_suite), false), 202);
    assert_eq!(kinds(&flight)[1], kind::CERTIFICATE);
    let certificate = records(&ecdsa_flight).swap_remove(1).1;
    let forged = replace_record(&flight, 1, &certificate);
    assert_eq!(
        client.receive(&forged, NOW),
        Err(Error::UnsupportedCertificate)
    );
}

#[test]
fn a_server_key_exchange_in_rsa_key_exchange_is_unexpected_message() {
    let suite = Tls12CipherSuite::RsaAes256CbcSha;
    let (mut client, flight) = first_flight(pair_for(suite, key_for(suite), false), 210);
    assert_eq!(
        kinds(&flight),
        [
            kind::SERVER_HELLO,
            kind::CERTIFICATE,
            kind::SERVER_HELLO_DONE
        ]
    );
    let ecdhe = Tls12CipherSuite::EcdheRsaAes256CbcSha;
    let (_, ecdhe_flight) = first_flight(pair_for(ecdhe, key_for(ecdhe), false), 211);
    let exchange = records(&ecdhe_flight).swap_remove(2).1;
    assert_eq!(exchange[0], kind::SERVER_KEY_EXCHANGE);
    let forged = insert_message(&flight, 2, &exchange);
    assert_eq!(client.receive(&forged, NOW), Err(Error::UnexpectedMessage));
}

/// The client's second flight with its ClientKeyExchange carrying
/// `encrypted` as the encrypted pre-master secret, and the server's answer
/// to it.
fn server_answers_premaster(seed: u64, encrypted: impl FnOnce(&[u8]) -> Vec<u8>) -> Error {
    let suite = Tls12CipherSuite::RsaAes128GcmSha256;
    let pair = pair_for(suite, key_for(suite), false);
    let (mut client, mut server, _) = connect(pair, seed);
    server.receive(&client.take_output(), NOW).expect("hello");
    client.receive(&server.take_output(), NOW).expect("flight");
    let flight = client.take_output();
    let mut all = records(&flight);
    let exchange = &mut all[0].1;
    assert_eq!(exchange[0], kind::CLIENT_KEY_EXCHANGE);
    let replaced = encrypted(&exchange[6..]);
    let mut message = alloc::vec![kind::CLIENT_KEY_EXCHANGE];
    message.extend_from_slice(&((replaced.len() + 2) as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&(replaced.len() as u16).to_be_bytes());
    message.extend_from_slice(&replaced);
    *exchange = message;
    let forged: Vec<u8> = all
        .iter()
        .flat_map(|(content_type, fragment)| record(*content_type, fragment))
        .collect();
    server.receive(&forged, NOW).expect_err("refused")
}

/// RSAEP of the 256-byte encoded message `em` under the test key.
fn raw_encrypt(em: &[u8]) -> Vec<u8> {
    let PrivateKey::Rsa(key) = rsa_key(2048) else {
        unreachable!("an rsaEncryption key")
    };
    key.public_key().verify_raw(em).expect("below n")
}

/// `00 02 PS 00 M` for a 256-byte key, with PS of nonzero bytes.
fn encoded(message: &[u8]) -> Vec<u8> {
    let mut em = alloc::vec![0x00, 0x02];
    em.resize(256 - message.len() - 1, 0x5a);
    em.push(0x00);
    em.extend_from_slice(message);
    em
}

#[test]
fn a_malformed_rsa_premaster_fails_only_at_the_clients_finished() {
    // Each of these goes on to the client's Finished, which the server
    // cannot open under the keys of its random pre-master secret: the same
    // error, at the same place, as a well-formed pre-master secret that is
    // not the client's.
    let mut version_ok = alloc::vec![3, 3];
    version_ok.resize(48, 0x11);
    let mut old_version = alloc::vec![3, 2];
    old_version.resize(48, 0x11);
    let mut bad_first_byte = encoded(&version_ok);
    bad_first_byte[0] = 1;
    let mut bad_second_byte = encoded(&version_ok);
    bad_second_byte[1] = 1;
    let mut no_separator = encoded(&version_ok);
    no_separator[256 - 49] = 0x5a;
    let cases: [(&str, Vec<u8>); 8] = [
        (
            "well formed, not the client's",
            raw_encrypt(&encoded(&version_ok)),
        ),
        // Not below the modulus: no RSA ciphertext, yet as long as one.
        ("all ones", alloc::vec![0xff; 256]),
        ("an older version", raw_encrypt(&encoded(&old_version))),
        ("47 bytes", raw_encrypt(&encoded(&version_ok[..47]))),
        (
            "49 bytes",
            raw_encrypt(&encoded(&[&version_ok[..], &[0]].concat())),
        ),
        ("first byte 01", raw_encrypt(&bad_first_byte)),
        ("second byte 01", raw_encrypt(&bad_second_byte)),
        ("no separator", raw_encrypt(&no_separator)),
    ];
    for (seed, (name, ciphertext)) in (220u64..).zip(cases) {
        assert_eq!(
            server_answers_premaster(seed, |_| ciphertext),
            Error::BadRecordMac,
            "{name}"
        );
    }
    // A ciphertext not as long as the modulus, 255 bytes or 257, is
    // visibly malformed.
    assert_eq!(
        server_answers_premaster(230, |encrypted| encrypted[1..].to_vec()),
        Error::DecodeError
    );
    assert_eq!(
        server_answers_premaster(231, |encrypted| [encrypted, &[0]].concat()),
        Error::DecodeError
    );
}

#[test]
fn psk_suites_need_a_key_on_both_sides_and_fail_at_finished_on_a_wrong_one() {
    let suite = Tls12CipherSuite::PskAes128GcmSha256;
    // A server without a pre-shared key does not choose a PSK suite.
    let pair = pair_with(
        key_for(suite),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
        },
        |s| s.protocol_versions(TLS12).tls12_cipher_suites(&[suite]),
    );
    let (mut client, mut server, _) = connect(pair, 240);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::NoCommonCipherSuite)
    );

    // A wrong key, and an identity the server does not have, both fail at
    // the client's Finished; the server records the identity sent.
    for (identity, key, seed) in [
        (&b"Client_identity"[..], &[0x11; 16][..], 241),
        (&b"stranger"[..], &[0x5c; 16][..], 242),
    ] {
        for suite in [
            Tls12CipherSuite::PskAes128GcmSha256,
            Tls12CipherSuite::EcdhePskAes128CbcSha256,
            Tls12CipherSuite::RsaPskChaCha20Poly1305,
        ] {
            let pair = pair_with(
                key_for(suite),
                |c| {
                    c.protocol_versions(TLS12)
                        .tls12_cipher_suites(&[suite])
                        .psk(ExternalPsk::new(identity, key).expect("a key"))
                },
                |s| {
                    s.protocol_versions(TLS12)
                        .tls12_cipher_suites(&[suite])
                        .psk(test_psk())
                },
            );
            let (mut client, mut server, _) = connect(pair, seed);
            assert_eq!(
                pump(&mut client, &mut server),
                Err(Error::BadRecordMac),
                "{suite:?}"
            );
            assert_eq!(server.psk_identity(), Some(identity), "{suite:?}");
        }
    }
}

#[test]
fn a_psk_client_key_exchange_without_its_identity_is_decode_error() {
    let suite = Tls12CipherSuite::PskAes256CbcSha;
    let pair = pair_for(suite, key_for(suite), true);
    let (mut client, mut server, _) = connect(pair, 250);
    server.receive(&client.take_output(), NOW).expect("hello");
    client.receive(&server.take_output(), NOW).expect("flight");
    let flight = client.take_output();
    assert_eq!(records(&flight)[0].1[0], kind::CLIENT_KEY_EXCHANGE);
    let empty = [kind::CLIENT_KEY_EXCHANGE, 0, 0, 0];
    let forged = replace_record(&flight, 0, &empty);
    assert_eq!(server.receive(&forged, NOW), Err(Error::DecodeError));
}

#[test]
fn an_ecdhe_psk_server_key_exchange_is_required_and_checked() {
    let suite = Tls12CipherSuite::EcdhePskChaCha20Poly1305;
    // Missing: the ServerHelloDone comes where the share must.
    let (mut client, flight) = first_flight(pair_for(suite, key_for(suite), true), 260);
    assert_eq!(
        kinds(&flight),
        [
            kind::SERVER_HELLO,
            kind::SERVER_KEY_EXCHANGE,
            kind::SERVER_HELLO_DONE
        ]
    );
    let without: Vec<u8> = records(&flight)
        .into_iter()
        .enumerate()
        .filter(|(at, _)| *at != 1)
        .flat_map(|(_, (content_type, fragment))| record(content_type, &fragment))
        .collect();
    assert_eq!(client.receive(&without, NOW), Err(Error::UnexpectedMessage));

    // A group the client did not offer, and an explicit curve.
    let (mut client, flight) = first_flight(pair_for(suite, key_for(suite), true), 261);
    let mut exchange = records(&flight).swap_remove(1).1;
    // The hint is empty: the curve type is at byte 6 and the group at 7.
    assert_eq!(exchange[6], 3);
    exchange[7..9].copy_from_slice(&0x001au16.to_be_bytes());
    let forged = replace_record(&flight, 1, &exchange);
    assert_eq!(client.receive(&forged, NOW), Err(Error::UnofferedGroup));
    let (mut client, flight) = first_flight(pair_for(suite, key_for(suite), true), 262);
    let mut exchange = records(&flight).swap_remove(1).1;
    exchange[6] = 1;
    let forged = replace_record(&flight, 1, &exchange);
    assert_eq!(client.receive(&forged, NOW), Err(Error::IllegalParameter));

    // A group the client supports but did not offer: P-256 to a client
    // that offered x25519 alone.
    let pair = pair_with(
        key_for(suite),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
                .groups(&[crate::NamedGroup::X25519])
        },
        |s| {
            s.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
        },
    );
    let (mut client, flight) = first_flight(pair, 263);
    let mut exchange = records(&flight).swap_remove(1).1;
    assert_eq!(exchange[7..9], 0x001du16.to_be_bytes());
    exchange[7..9].copy_from_slice(&0x0017u16.to_be_bytes());
    let forged = replace_record(&flight, 1, &exchange);
    assert_eq!(client.receive(&forged, NOW), Err(Error::UnofferedGroup));
}

#[test]
fn a_certificate_request_in_a_psk_suite_is_unexpected_message() {
    let ecdhe = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
    let (certified, verifier) = super::identity(p256_key(270), 3);
    let asking = pair_with(
        key_for(ecdhe),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[ecdhe])
                .client_certificate(certified)
        },
        |s| {
            s.protocol_versions(TLS12)
                .client_auth(crate::ClientAuth::Required(verifier))
        },
    );
    let (_, asked) = first_flight(asking, 271);
    let request = records(&asked)
        .into_iter()
        .find(|(_, message)| message[0] == kind::CERTIFICATE_REQUEST)
        .expect("a CertificateRequest")
        .1;
    for suite in [
        Tls12CipherSuite::PskAes128GcmSha256,
        Tls12CipherSuite::EcdhePskAes128CbcSha,
    ] {
        let (mut client, flight) = first_flight(pair_for(suite, key_for(suite), true), 272);
        let done = kinds(&flight).len() - 1;
        let forged = insert_message(&flight, done, &request);
        assert_eq!(
            client.receive(&forged, NOW),
            Err(Error::UnexpectedMessage),
            "{suite:?}"
        );
    }
}

#[test]
fn a_flipped_or_cut_ccm_record_is_bad_record_mac() {
    for (suite, tag_len) in [
        (Tls12CipherSuite::EcdheEcdsaAes128Ccm, 16),
        (Tls12CipherSuite::EcdheEcdsaAes256Ccm8, 8),
        (Tls12CipherSuite::PskAes128Ccm8, 8),
    ] {
        for change in 0..3 {
            let pair = pair_for(suite, key_for(suite), true);
            let (mut client, mut server, _) = connect(pair, 280 + change);
            pump(&mut client, &mut server).expect("handshake");
            client.send(b"sixteen bytes!!!").expect("sends");
            let mut wire = client.take_output();
            // 5 header, 8 explicit nonce, 16 content, then the tag.
            assert_eq!(wire.len(), 5 + 8 + 16 + tag_len, "{suite:?}");
            match change {
                0 => wire[5 + 8] ^= 1,
                1 => *wire.last_mut().expect("a tag") ^= 1,
                _ => {
                    wire.truncate(5 + 8 + tag_len - 1);
                    let length = (wire.len() - 5) as u16;
                    wire[3..5].copy_from_slice(&length.to_be_bytes());
                }
            }
            assert_eq!(
                server.receive(&wire, NOW),
                Err(Error::BadRecordMac),
                "{suite:?} {change}"
            );
        }
    }
}

#[test]
fn a_session_ticket_extension_not_asked_for_or_not_empty_is_refused() {
    let suite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
    // A client without a session store asks for no ticket.
    let (mut client, flight) = first_flight(pair_for(suite, key_for(suite), false), 290);
    let forged = rewrite_server_hello(&flight, |hello| {
        hello.extensions.push((SESSION_TICKET, Vec::new()));
    });
    assert_eq!(
        client.receive(&forged, NOW),
        Err(Error::UnsolicitedExtension)
    );
    // A client that asked: the ServerHello's extension must be empty.
    let store = alloc::sync::Arc::new(crate::MemorySessionStore::new(2));
    let pair = pair_with(
        key_for(suite),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .session_store(store)
        },
        |s| s.protocol_versions(TLS12),
    );
    let (mut client, flight) = first_flight(pair, 291);
    let forged = rewrite_server_hello(&flight, |hello| {
        let at = find(&hello.extensions, SESSION_TICKET);
        hello.extensions[at].1 = alloc::vec![1];
    });
    assert_eq!(client.receive(&forged, NOW), Err(Error::DecodeError));
}

#[test]
fn a_server_asks_for_a_client_certificate_in_rsa_psk_only_of_the_psk_suites() {
    // A pre-shared key alone authenticates the client in PSK and ECDHE_PSK
    // (RFC 4279 §2): a server set to require a certificate sends no
    // CertificateRequest there, and the handshake completes without one.
    // RSA_PSK asks, as OpenSSL's server does, with or without a hint.
    let (_, verifier) = super::identity(p256_key(300), 4);
    for (suite, hint) in [
        (Tls12CipherSuite::PskAes128GcmSha256, false),
        (Tls12CipherSuite::EcdhePskAes128CbcSha, false),
        (Tls12CipherSuite::RsaPskAes128CbcSha, false),
        (Tls12CipherSuite::RsaPskAes128CbcSha, true),
    ] {
        let rsa_psk = suite.key_exchange() == crate::Tls12KeyExchange::RsaPsk;
        let client_certified = super::identity(p256_key(300), 4).0;
        let pair = pair_with(
            key_for(suite),
            |c| {
                c.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[suite])
                    .psk(test_psk())
                    .client_certificate(client_certified)
            },
            |s| {
                let s = s
                    .protocol_versions(TLS12)
                    .tls12_cipher_suites(&[suite])
                    .psk(test_psk())
                    .client_auth(crate::ClientAuth::Required(alloc::sync::Arc::clone(
                        &verifier,
                    )));
                if hint {
                    s.psk_identity_hint(b"hint")
                } else {
                    s
                }
            },
        );
        let (mut client, mut server, _) = connect(pair, 301);
        server.receive(&client.take_output(), NOW).expect("hello");
        let flight = server.take_output();
        assert_eq!(
            kinds(&flight).contains(&kind::CERTIFICATE_REQUEST),
            rsa_psk,
            "{suite:?} {hint}"
        );
        client.receive(&flight, NOW).expect("the server's flight");
        pump(&mut client, &mut server).expect("handshake");
        assert!(server.is_connected());
        assert_eq!(server.peer_certificates().len(), usize::from(rsa_psk));
    }
}

#[test]
fn a_client_without_a_pre_shared_key_offers_no_psk_suite() {
    let (mut client, _, _) = connect(
        pair_with(
            key_for(Tls12CipherSuite::RsaAes128CbcSha),
            |c| c.protocol_versions(TLS12),
            |s| s.protocol_versions(TLS12),
        ),
        310,
    );
    let hello = client.take_output();
    let offered: Vec<u16> = crate::message::ClientHello::decode(&records(&hello)[0].1[4..])
        .expect("a hello")
        .cipher_suites
        .iter()
        .collect();
    let expected: Vec<u16> = Tls12CipherSuite::DEFAULT
        .iter()
        .filter(|suite| !suite.key_exchange().uses_psk())
        .map(|suite| suite.code())
        .collect();
    assert_eq!(offered, expected);
    // A server's identities must differ.
    let twice = crate::ServerConfig::builder(alloc::vec![super::identity(p256_key(311), 5).0])
        .psk(test_psk())
        .psk(test_psk())
        .build();
    assert_eq!(twice.err(), Some(Error::InvalidConfig));
    assert!(ExternalPsk::new(b"id", &[]).is_err());
    assert!(ExternalPsk::new(&[0; 0x10000], &[1]).is_err());
}

#[test]
fn a_rsa_key_exchange_client_logs_its_pre_master_secret() {
    // The NSS key log's RSA line: the first eight bytes of the encryption
    // in the ClientKeyExchange, and the pre-master secret, which starts
    // with the client's version.
    struct Rsa(std::sync::Mutex<Vec<(Vec<u8>, Vec<u8>)>>);
    impl crate::KeyLog for Rsa {
        fn log(&self, _: &str, _: &[u8; 32], _: &[u8]) {}
        fn log_rsa(&self, prefix: &[u8; 8], premaster: &[u8]) {
            self.0
                .lock()
                .expect("lock")
                .push((prefix.to_vec(), premaster.to_vec()));
        }
    }
    let logged = alloc::sync::Arc::new(Rsa(std::sync::Mutex::new(Vec::new())));
    let suite = Tls12CipherSuite::RsaAes128CbcSha256;
    let client_log = alloc::sync::Arc::clone(&logged);
    let pair = pair_with(
        key_for(suite),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .key_log(client_log)
        },
        |s| s.protocol_versions(TLS12),
    );
    let (mut client, mut server, _) = connect(pair, 320);
    server.receive(&client.take_output(), NOW).expect("hello");
    client.receive(&server.take_output(), NOW).expect("flight");
    let flight = client.take_output();
    let exchange = &records(&flight)[0].1;
    let lines = logged.0.lock().expect("lock").clone();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].0, exchange[6..14]);
    assert_eq!(lines[0].1.len(), 48);
    assert_eq!(lines[0].1[..2], [3, 3]);
}

#[test]
fn a_key_under_rsassa_pss_serves_no_rsa_key_exchange() {
    // The certificate's key may sign but not decrypt: a client offering
    // RSA key exchange alone finds no suite, as with OpenSSL's server.
    for suite in [
        Tls12CipherSuite::RsaAes128GcmSha256,
        Tls12CipherSuite::RsaPskAes128CbcSha,
    ] {
        let PrivateKey::Rsa(rsa) = rsa_key(2048) else {
            unreachable!("an rsaEncryption key")
        };
        let pss = PrivateKey::RsaPss {
            key: rsa,
            parameters: None,
        };
        let (mut client, mut server, _) = connect(pair_for(suite, pss, true), 320);
        assert_eq!(
            server.receive(&client.take_output(), NOW),
            Err(Error::NoCommonCipherSuite),
            "{suite:?}"
        );
    }
}

#[test]
fn a_server_hello_of_a_suite_without_ecc_carries_no_point_formats() {
    // OpenSSL's server sends ec_point_formats only for an ECC suite.
    for (suite, ecc) in [
        (Tls12CipherSuite::RsaAes128GcmSha256, false),
        (Tls12CipherSuite::PskAes128GcmSha256, false),
        (Tls12CipherSuite::RsaPskAes128GcmSha256, false),
        (Tls12CipherSuite::EcdhePskAes128CbcSha256, true),
        (Tls12CipherSuite::EcdheRsaAes128GcmSha256, true),
    ] {
        let (_, flight) = first_flight(pair_for(suite, key_for(suite), true), 330);
        let mut formats = None;
        rewrite_server_hello(&flight, |hello| {
            formats = Some(
                hello
                    .extensions
                    .iter()
                    .any(|(code, _)| *code == crate::extension::EC_POINT_FORMATS),
            );
        });
        assert_eq!(formats, Some(ecc), "{suite:?}");
    }
}

#[test]
fn a_psk_server_without_a_hint_sends_no_server_key_exchange() {
    // RFC 4279 §2: the ServerKeyExchange of PSK and RSA_PSK carries only
    // the hint, and a server with none omits it, as OpenSSL's does.
    for (suite, expected) in [
        (
            Tls12CipherSuite::PskAes128GcmSha256,
            alloc::vec![kind::SERVER_HELLO, kind::SERVER_HELLO_DONE],
        ),
        (
            Tls12CipherSuite::RsaPskAes128GcmSha256,
            alloc::vec![
                kind::SERVER_HELLO,
                kind::CERTIFICATE,
                kind::SERVER_HELLO_DONE
            ],
        ),
    ] {
        let (_, flight) = first_flight(pair_for(suite, key_for(suite), true), 340);
        assert_eq!(kinds(&flight), expected, "{suite:?}");
    }
}

#[test]
fn an_unknown_identity_with_a_zero_key_fails_at_finished() {
    // The random key that stands in for an identity the server does not
    // have is what keeps a client that guesses a zero key out: without
    // the draw, such a client would connect.
    let suite = Tls12CipherSuite::PskAes128GcmSha256;
    for len in [16, 32] {
        let zero = ExternalPsk::new(b"stranger", &alloc::vec![0; len]).expect("a key");
        let pair = pair_with(
            key_for(suite),
            |c| {
                c.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[suite])
                    .psk(zero)
            },
            |s| {
                s.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[suite])
                    .psk(test_psk())
            },
        );
        let (mut client, mut server, _) = connect(pair, 350);
        assert_eq!(
            pump(&mut client, &mut server),
            Err(Error::BadRecordMac),
            "{len}"
        );
        assert!(!server.is_connected());
    }
}

#[test]
fn an_unknown_identity_gets_a_stand_in_as_long_as_a_known_key() {
    // The pre-master secret, and with it the PRF's work, is as long
    // whether the identity exists or not.
    use crate::tls12::key_exchange::psk_premaster;
    use crate::tls12::server::psk_or_stand_in;
    for key_len in [16, 32, 48] {
        let config = crate::ServerConfig::builder(alloc::vec![super::identity(p256_key(351), 4).0])
            .psk(ExternalPsk::new(b"Client_identity", &alloc::vec![0x5c; key_len]).expect("a key"))
            .build()
            .expect("server config");
        let mut rng = crate::test_support::TestRng::new(352);
        let known =
            psk_or_stand_in(&config, config.psk_for(b"Client_identity"), &mut rng).expect("a key");
        let unknown =
            psk_or_stand_in(&config, config.psk_for(b"stranger"), &mut rng).expect("a key");
        assert_eq!(known.len(), key_len);
        assert_eq!(unknown.len(), key_len);
        assert_ne!(unknown[..], [0; 48][..key_len], "drawn, not zeros");
        let premaster = |key: &[u8]| {
            psk_premaster(&alloc::vec![0; key.len()], key)
                .expect("fits")
                .len()
        };
        assert_eq!(premaster(&known), premaster(&unknown), "{key_len}");
    }
}

#[test]
fn a_client_of_tls_1_2_sends_the_ecc_extensions_only_with_an_ecc_suite() {
    // RFC 8422 §4: a client that proposes no ECC suite sends neither
    // supported_groups nor ec_point_formats; RFC 7919 §3 brings
    // supported_groups back, with the FFDHE groups alone, for DHE.
    use crate::extension::{EC_POINT_FORMATS, SUPPORTED_GROUPS};
    for (suites, groups, formats) in [
        (&[Tls12CipherSuite::PskAes128GcmSha256][..], None, false),
        (&[Tls12CipherSuite::RsaAes128GcmSha256][..], None, false),
        (
            &[Tls12CipherSuite::DheRsaAes128GcmSha256][..],
            Some(alloc::vec![0x0100u16, 0x0101]),
            false,
        ),
        (
            &[Tls12CipherSuite::EcdhePskChaCha20Poly1305][..],
            Some(alloc::vec![0x001d, 0x0017, 0x001e, 0x0018, 0x0019]),
            true,
        ),
    ] {
        let pair = pair_with(
            key_for(suites[0]),
            |c| {
                c.protocol_versions(TLS12)
                    .tls12_cipher_suites(suites)
                    .psk(test_psk())
            },
            |s| s,
        );
        let (mut client, _, _) = connect(pair, 360);
        let hello = client.take_output();
        let mut seen = (None, false);
        super::refusals::rewrite_client_hello(&hello, |extensions| {
            seen.0 = extensions
                .iter()
                .find(|(code, _)| *code == SUPPORTED_GROUPS)
                .map(|(_, data)| {
                    data[2..]
                        .chunks(2)
                        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                        .collect::<Vec<u16>>()
                });
            seen.1 = extensions.iter().any(|(code, _)| *code == EC_POINT_FORMATS);
        });
        assert_eq!(seen, (groups, formats), "{suites:?}");
    }
}

/// A pair whose server has `psk` and no certificate, as `s_server -nocert
/// -psk` runs, and whose client is set up by `client`.
fn certificateless_pair(
    client: impl FnOnce(crate::ClientConfigBuilder) -> crate::ClientConfigBuilder,
) -> Pair {
    let pair = pair_with(p256_key(160), client, |s| s);
    let server = crate::ServerConfig::builder(Vec::new())
        .psk(test_psk())
        .build()
        .expect("a server of pre-shared keys alone");
    Pair {
        server: alloc::sync::Arc::new(server),
        ..pair
    }
}

#[test]
fn a_server_with_a_pre_shared_key_and_no_certificate_serves_the_psk_suites_alone() {
    // A default client runs TLS 1.3 with the key (psk13.rs); one of TLS
    // 1.2 gets the server's first PSK suite it offers: DHE_PSK with
    // ChaCha20-Poly1305, RSA_PSK needing an RSA key.
    let pair = certificateless_pair(|c| c.psk(test_psk()));
    let (mut client, mut server, _) = connect(pair, 161);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(
        client.protocol_version(),
        Some(crate::ProtocolVersion::Tls13)
    );
    assert_eq!(server.psk_identity(), Some(test_psk().identity()));
    let pair = certificateless_pair(|c| c.protocol_versions(TLS12).psk(test_psk()));
    let (mut client, mut server, _) = connect(pair, 161);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(
        client.protocol_version(),
        Some(crate::ProtocolVersion::Tls12)
    );
    assert_eq!(
        client.tls12_cipher_suite(),
        Some(Tls12CipherSuite::DhePskChaCha20Poly1305)
    );
    assert!(client.peer_certificates().is_empty());
    // Each of the other key exchanges it can run.
    for suite in [
        Tls12CipherSuite::PskAes128GcmSha256,
        Tls12CipherSuite::EcdhePskAes128CbcSha256,
        Tls12CipherSuite::DhePskAes128Ccm8,
    ] {
        let pair = certificateless_pair(|c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
        });
        let pair = Pair {
            server: alloc::sync::Arc::new(
                crate::ServerConfig::builder(Vec::new())
                    .psk(test_psk())
                    .tls12_cipher_suites(Tls12CipherSuite::ALL)
                    .build()
                    .expect("config"),
            ),
            ..pair
        };
        let (mut client, mut server, _) = connect(pair, 162);
        pump(&mut client, &mut server).expect("handshake");
        assert_eq!(client.tls12_cipher_suite(), Some(suite));
    }
    // RSA_PSK, and any suite with a certificate, cannot run:
    // handshake_failure, as from `s_server -nocert`.
    for suites in [
        &[Tls12CipherSuite::RsaPskAes128GcmSha256][..],
        &[Tls12CipherSuite::EcdheRsaAes128GcmSha256][..],
    ] {
        let pair = certificateless_pair(|c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(suites)
                .psk(test_psk())
        });
        let (mut client, mut server, _) = connect(pair, 163);
        assert_eq!(
            pump(&mut client, &mut server),
            Err(Error::NoCommonCipherSuite)
        );
    }
    // A client without the key offers no PSK suite in TLS 1.2, and a TLS
    // 1.3 handshake without a PSK needs a certificate: handshake_failure
    // either way.
    let pair = certificateless_pair(|c| c.protocol_versions(TLS12));
    let (mut client, mut server, _) = connect(pair, 164);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::NoCommonCipherSuite)
    );
    let pair = certificateless_pair(|c| c);
    let (mut client, mut server, _) = connect(pair, 165);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::NoCommonSignatureScheme)
    );
    assert_eq!(Error::NoCommonSignatureScheme.alert().code(), 40);
}

#[test]
fn a_server_without_a_certificate_needs_a_pre_shared_key() {
    assert_eq!(
        crate::ServerConfig::builder(Vec::new()).build().err(),
        Some(Error::InvalidConfig)
    );
    assert!(
        crate::ServerConfig::builder(Vec::new())
            .psk(test_psk())
            .protocol_versions(&[crate::ProtocolVersion::Tls13])
            .build()
            .is_ok()
    );
}

#[test]
fn an_rsa_encryption_certificate_is_chosen_and_then_needs_a_scheme_for_its_key() {
    // Both oracles choose an rsaEncryption certificate's suite whatever
    // schemes the client lists, and refuse it then without a scheme for its
    // key ("no suitable signature algorithm"), RSA key exchange and RSA_PSK
    // included; the PSK suite after it never stands in.
    use crate::SignatureScheme as S;
    let psk = Tls12CipherSuite::PskAes128GcmSha256;
    for suite in [
        Tls12CipherSuite::RsaAes128GcmSha256,
        Tls12CipherSuite::RsaPskAes128GcmSha256,
        Tls12CipherSuite::EcdheRsaAes128GcmSha256,
        Tls12CipherSuite::DheRsaAes128GcmSha256,
    ] {
        for (schemes, answer) in [
            (
                &[S::EcdsaSecp256r1Sha256][..],
                Err(Error::NoCommonSignatureScheme),
            ),
            (
                &[S::RsaPssPssSha256][..],
                Err(Error::NoCommonSignatureScheme),
            ),
            (&[S::RsaPssRsaeSha256][..], Ok(suite)),
            (&[S::RsaPkcs1Sha256][..], Ok(suite)),
        ] {
            let pair = pair_with(
                rsa_key(2048),
                |c| {
                    c.protocol_versions(TLS12)
                        .tls12_cipher_suites(&[suite, psk])
                        .psk(test_psk())
                        .signature_schemes(schemes)
                },
                |s| {
                    s.protocol_versions(TLS12)
                        .tls12_cipher_suites(&[suite, psk])
                        .psk(test_psk())
                },
            );
            let (mut client, mut server, _) = connect(pair, 330);
            let served = pump(&mut client, &mut server)
                .map(|()| client.tls12_cipher_suite().expect("a TLS 1.2 suite"));
            assert_eq!(served, answer, "{suite:?} {schemes:?}");
        }
    }
}

/// A certificate for `key`, self-signed for `localhost`, with keyUsage
/// `bits`, or none for 0.
fn with_usage(key: &PrivateKey, bits: u16) -> oxi_ssl_x509::Certificate {
    use oxi_ssl_asn1::DateTime;
    use oxi_ssl_x509::{
        Algorithm, AttributeValue, CertificateBuilder, Extension, KeyUsage, Name, Validity,
    };
    let name = Name::from_attributes([(
        oxi_ssl_x509::name::attribute::COMMON_NAME,
        AttributeValue::Utf8("localhost".into()),
    )]);
    let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
    let mut builder = CertificateBuilder::new(
        3.into(),
        name.clone(),
        Validity::new(date(2026), date(2036)),
        name,
        &key.public_key(),
    );
    if bits != 0 {
        builder = builder.extension(Extension::from_value(
            true,
            &KeyUsage::new(bits).expect("usage"),
        ));
    }
    let algorithm = Algorithm::for_key(key.algorithm(), Some(oxi_ssl_hash::Algorithm::Sha256))
        .or_else(|| Algorithm::for_key(key.algorithm(), None))
        .expect("an algorithm");
    builder
        .sign_deterministic(key, algorithm)
        .expect("certificate")
}

/// A client and a server of TLS 1.2 alone on `suite`, the server with
/// `key` under a certificate of keyUsage `bits`, which the client trusts.
fn pair_with_usage(
    suite: Tls12CipherSuite,
    key: PrivateKey,
    bits: u16,
    versions: &[crate::ProtocolVersion],
) -> (Connection, Connection) {
    use alloc::sync::Arc;
    let certificate = with_usage(&key, bits);
    let client = crate::ClientConfig::builder(Arc::new(super::TrustExactly(certificate.clone())))
        .protocol_versions(versions)
        .tls12_cipher_suites(&[suite])
        .build()
        .expect("client config");
    let server = crate::ServerConfig::builder(alloc::vec![
        crate::CertifiedKey::new(alloc::vec![certificate], key).expect("pair")
    ])
    .protocol_versions(versions)
    .tls12_cipher_suites(&[suite])
    .build()
    .expect("server config");
    (
        Connection::client(
            Arc::new(client),
            alloc::boxed::Box::new(crate::test_support::TestRng::new(340)),
            NOW,
        )
        .expect("client"),
        Connection::server(
            Arc::new(server),
            alloc::boxed::Box::new(crate::test_support::TestRng::new(341)),
        ),
    )
}

#[test]
fn an_ecdsa_certificate_whose_key_usage_leaves_out_signing_serves_no_suite() {
    // Both oracles pass an ECDSA certificate over when its keyUsage has no
    // digitalSignature (RFC 8422 §5.3); one with no keyUsage serves.
    use oxi_ssl_x509::KeyUsage;
    let suite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
    for (bits, answer) in [
        (KeyUsage::KEY_AGREEMENT, Err(Error::NoCommonCipherSuite)),
        (KeyUsage::KEY_ENCIPHERMENT, Err(Error::NoCommonCipherSuite)),
        (KeyUsage::DIGITAL_SIGNATURE, Ok(())),
        (0, Ok(())),
    ] {
        let (mut client, mut server) = pair_with_usage(suite, p256_key(31), bits, TLS12);
        assert_eq!(pump(&mut client, &mut server), answer, "{bits:#x}");
    }
}

#[test]
fn a_tls12_client_refuses_an_eddsa_certificate_that_may_not_sign() {
    // Both oracles' servers serve an Ed25519 certificate whose keyUsage is
    // keyAgreement alone, and both oracles' clients refuse it after the
    // chain with handshake_failure; TLS 1.3 does not look.
    use oxi_ssl_x509::KeyUsage;
    let suite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
    let (mut client, mut server) = pair_with_usage(
        suite,
        super::ed25519_key(32),
        KeyUsage::KEY_AGREEMENT,
        TLS12,
    );
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::CertificateNotForSigning)
    );
    assert_eq!(
        Error::CertificateNotForSigning.alert(),
        crate::AlertDescription::HandshakeFailure
    );
    let (mut client, mut server) = pair_with_usage(
        suite,
        super::ed25519_key(32),
        KeyUsage::KEY_AGREEMENT,
        &[crate::ProtocolVersion::Tls13],
    );
    assert_eq!(pump(&mut client, &mut server), Ok(()));
    assert!(!client.is_handshaking());
}
