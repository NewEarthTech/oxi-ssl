//! TLS 1.3 with an external pre-shared key (RFC 9846 §4.3.11): with and
//! without a key exchange, on a server with and without a certificate, a
//! wrong key, an unknown identity, a HelloRetryRequest, and beside a
//! ticket.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::resumption::{run, ticket_key};
use super::{NOW, Pair, identity, ml_dsa_key, pair_with, pump};
use crate::test_support::TestRng;
use crate::{
    CipherSuite, ClientConfig, ClientConfigBuilder, Connection, EarlyData, ExternalPsk,
    MemorySessionStore, NamedGroup, ProtocolVersion, ServerConfig, ServerConfigBuilder,
    SessionStore,
};

const IDENTITY: &[u8] = b"Client_identity";
const KEY: [u8; 16] = [0x5c; 16];

fn psk(identity: &[u8], key: &[u8]) -> ExternalPsk {
    ExternalPsk::new(identity, key).expect("a key")
}

/// A client and a server of TLS 1.3 alone that share `IDENTITY`'s key;
/// the server holds a certificate when `certified`.
fn psk_pair(
    certified: bool,
    client: impl FnOnce(ClientConfigBuilder) -> ClientConfigBuilder,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> Pair {
    let tls13 = [ProtocolVersion::Tls13];
    let client =
        |c: ClientConfigBuilder| client(c.protocol_versions(&tls13).psk(psk(IDENTITY, &KEY)));
    let server =
        |s: ServerConfigBuilder| server(s.protocol_versions(&tls13).psk(psk(IDENTITY, &KEY)));
    if certified {
        return pair_with(ml_dsa_key(50), client, server);
    }
    let mut pair = pair_with(ml_dsa_key(50), client, |s| s);
    let config = server(ServerConfig::builder(Vec::new()).key_log(pair.server_log.clone()));
    pair.server = Arc::new(config.build().expect("a server of its PSK alone"));
    pair
}

/// The client's and the server's first error, after a ClientHello from
/// `pair`'s client, or `None` for a handshake that completes.
fn outcome(pair: &Pair, seed: u64) -> Option<u8> {
    let mut client =
        Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(seed)), NOW)
            .expect("starts");
    let mut server = Connection::server(Arc::clone(&pair.server), Box::new(TestRng::new(seed + 1)));
    match pump(&mut client, &mut server) {
        Ok(()) => None,
        Err(error) => Some(error.alert().code()),
    }
}

#[test]
fn an_external_psk_runs_tls_1_3_with_a_key_exchange() {
    for certified in [true, false] {
        let pair = psk_pair(certified, |c| c, |s| s);
        let (client, server) = run(&pair, 300);
        for side in [&client, &server] {
            assert_eq!(side.protocol_version(), Some(ProtocolVersion::Tls13));
            assert!(side.is_resumed(), "{certified}");
            assert_eq!(side.psk_identity(), Some(IDENTITY), "{certified}");
            assert!(side.group().is_some(), "psk_dhe_ke");
            assert_eq!(side.cipher_suite().map(|s| s.hash_len()), Some(32));
        }
        assert!(client.peer_certificates().is_empty(), "no certificate");
        assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
    }
}

#[test]
fn psk_ke_runs_with_no_key_exchange_only_when_the_server_prefers_it() {
    for (allow, prefer, dhe) in [
        (false, false, true),
        (true, false, true),
        (true, true, false),
        (false, true, true),
    ] {
        let pair = psk_pair(
            true,
            |c| c.psk_ke(true),
            |s| s.psk_ke(allow).prefer_psk_ke(prefer),
        );
        let (client, server) = run(&pair, 310);
        assert!(client.is_resumed() && server.is_resumed());
        assert_eq!(client.group().is_some(), dhe, "{allow} {prefer}");
        assert_eq!(server.group().is_some(), dhe, "{allow} {prefer}");
    }
}

#[test]
fn a_wrong_key_is_decrypt_error() {
    for certified in [true, false] {
        let pair = psk_pair(certified, |c| c.psk(psk(IDENTITY, &[0x5d; 16])), |s| s);
        assert_eq!(outcome(&pair, 320), Some(51), "{certified}");
    }
}

#[test]
fn an_unknown_identity_is_a_wrong_key_without_a_certificate_and_passed_over_with_one() {
    let stranger = |c: ClientConfigBuilder| c.psk(psk(b"stranger", &KEY));
    assert_eq!(outcome(&psk_pair(false, stranger, |s| s), 330), Some(51));
    let (client, server) = run(&psk_pair(true, stranger, |s| s), 340);
    assert!(!client.is_resumed() && !server.is_resumed());
    assert!(!client.peer_certificates().is_empty(), "a full handshake");
    assert_eq!(server.psk_identity(), None);
}

#[test]
fn a_server_without_a_certificate_refuses_a_client_without_its_key() {
    let mut pair = psk_pair(false, |c| c, |s| s);
    let (_, verifier) = identity(ml_dsa_key(51), 2);
    let client = ClientConfig::builder(verifier)
        .protocol_versions(&[ProtocolVersion::Tls13])
        .build()
        .expect("client");
    pair.client = Arc::new(client);
    assert_eq!(outcome(&pair, 350), Some(40), "handshake_failure");
}

#[test]
fn a_hello_retry_request_keeps_the_psk() {
    let pair = psk_pair(
        true,
        |c| {
            c.groups(&[NamedGroup::X25519, NamedGroup::X25519MlKem768])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::X25519MlKem768]),
    );
    let (client, server) = run(&pair, 360);
    assert!(client.hello_retried() && server.hello_retried());
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(server.psk_identity(), Some(IDENTITY));
    assert_eq!(client.group(), Some(NamedGroup::X25519MlKem768));
}

#[test]
fn a_flipped_binder_is_decrypt_error() {
    let pair = psk_pair(false, |c| c, |s| s);
    let mut client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(370)), NOW)
        .expect("starts");
    let mut server = Connection::server(Arc::clone(&pair.server), Box::new(TestRng::new(371)));
    let mut hello = client.take_output();
    let last = hello.len() - 1;
    hello[last] ^= 1;
    let error = server.receive(&hello, NOW).expect_err("refused");
    assert_eq!(error.alert().code(), 51);
}

#[test]
fn the_identity_goes_out_with_an_age_of_zero_and_a_sha_256_binder() {
    let pair = psk_pair(true, |c| c, |s| s);
    let client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(380)), NOW);
    let hello = client.expect("starts").take_output();
    let mut expected = Vec::new();
    expected.extend_from_slice(&(IDENTITY.len() as u16).to_be_bytes());
    expected.extend_from_slice(IDENTITY);
    expected.extend_from_slice(&[0; 4]);
    expected.extend_from_slice(&[0, 33, 32]);
    assert!(
        hello
            .windows(expected.len())
            .any(|window| window == expected.as_slice()),
        "identity, age 0, one binder of 32 bytes"
    );
}

#[test]
fn a_ticket_goes_first_and_the_external_psk_second() {
    let store = Arc::new(MemorySessionStore::new(16));
    let client_store = Arc::clone(&store);
    let pair = psk_pair(
        true,
        |c| c.session_store(client_store).early_data(true),
        |s| s.ticket_key(ticket_key(9)).max_early_data(1024),
    );
    let (first, _) = run(&pair, 390);
    assert_eq!(first.psk_identity(), Some(IDENTITY));
    assert_eq!(store.len(), 1, "one ticket after a PSK handshake");
    // The server opens the ticket, the first identity, and takes it.
    let (client, server) = run(&pair, 400);
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(server.psk_identity(), None, "the ticket, not the key");
    // A server that cannot open the ticket takes the external key, the
    // second identity, and no 0-RTT data.
    run(&pair, 410);
    let other = psk_pair(true, |c| c, |s| s.ticket_key(ticket_key(10)));
    let pair = Pair {
        server: other.server,
        ..pair
    };
    let mut client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(420)), NOW)
        .expect("starts");
    assert_eq!(client.send_early_data(b"early"), Ok(5));
    let mut server = Connection::server(Arc::clone(&pair.server), Box::new(TestRng::new(421)));
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(server.psk_identity(), Some(IDENTITY));
    assert_eq!(client.early_data(), EarlyData::Rejected);
}

#[test]
fn no_0rtt_data_is_offered_under_an_external_psk() {
    let pair = psk_pair(true, |c| c.early_data(true), |s| s.max_early_data(1024));
    let mut client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(430)), NOW)
        .expect("starts");
    assert!(client.send_early_data(b"early").is_err());
    assert_eq!(client.early_data(), EarlyData::NotOffered);
    let mut server = Connection::server(Arc::clone(&pair.server), Box::new(TestRng::new(431)));
    pump(&mut client, &mut server).expect("handshake");
    assert!(server.is_resumed());
}

#[test]
fn a_server_that_chose_a_suite_of_another_hash_passes_the_key_over() {
    let suites = [
        CipherSuite::Aes256GcmSha384,
        CipherSuite::ChaCha20Poly1305Sha256,
    ];
    let pair = psk_pair(true, |c| c, |s| s.cipher_suites(&suites));
    let (client, server) = run(&pair, 440);
    assert_eq!(client.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
    assert!(!client.is_resumed() && !server.is_resumed());
    assert_eq!(client.peer_certificates().len(), 1, "a full handshake");
}

#[test]
fn a_server_without_a_certificate_chooses_among_the_sha_256_suites() {
    let suites = [CipherSuite::Aes256GcmSha384, CipherSuite::Aes128GcmSha256];
    let pair = psk_pair(false, |c| c, |s| s.cipher_suites(&suites));
    let (client, server) = run(&pair, 450);
    assert_eq!(client.cipher_suite(), Some(CipherSuite::Aes128GcmSha256));
    assert!(client.is_resumed() && server.is_resumed());
}

#[test]
fn a_client_without_a_suite_of_its_key_s_hash_still_offers_it() {
    // As OpenSSL's client does; a server with a certificate passes the
    // key over for a full handshake under the suite it picks.
    let pair = psk_pair(
        true,
        |c| c.cipher_suites(&[CipherSuite::Aes256GcmSha384]),
        |s| s,
    );
    let client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(460)), NOW);
    let hello = client.expect("starts").take_output();
    assert!(
        hello
            .windows(IDENTITY.len())
            .any(|window| window == IDENTITY),
        "the identity offered"
    );
    let (client, _) = run(&pair, 470);
    assert!(!client.is_resumed());
    assert_eq!(client.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
}

/// 0-RTT data goes only under the first identity (§4.3.10): a server that
/// took the external key, the second, and accepts the data is refused.
#[test]
fn early_data_accepted_under_the_second_identity_is_illegal_parameter() {
    let store = Arc::new(MemorySessionStore::new(16));
    let client_store = Arc::clone(&store);
    let pair = psk_pair(
        true,
        |c| c.session_store(client_store).early_data(true),
        |s| s.ticket_key(ticket_key(9)).max_early_data(1024),
    );
    run(&pair, 480);
    let other = psk_pair(true, |c| c, |s| s.ticket_key(ticket_key(10)));
    let pair = Pair {
        server: other.server,
        server_log: other.server_log,
        ..pair
    };
    let mut client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(490)), NOW)
        .expect("starts");
    client.send_early_data(b"x").expect("sends");
    let mut server = Connection::server(Arc::clone(&pair.server), Box::new(TestRng::new(491)));
    server.receive(&client.take_output(), NOW).expect("answers");
    assert_eq!(server.psk_identity(), Some(IDENTITY), "the second identity");
    let secret = pair.server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
    let suite = server.cipher_suite().expect("a suite");
    let flight =
        super::refusals::rewrite_flight(&server.take_output(), suite, &secret, |messages| {
            let ee = &mut messages[0];
            ee.extend([0, 42, 0, 0]);
            let block = u16::from_be_bytes([ee[4], ee[5]]) + 4;
            ee[4..6].copy_from_slice(&block.to_be_bytes());
            let len = (ee.len() - 4) as u32;
            ee[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        });
    assert_eq!(
        client.receive(&flight, NOW),
        Err(crate::Error::IllegalParameter)
    );
}

/// After a HelloRetryRequest for a suite of another hash, the second
/// ClientHello drops the PSK that hash cannot use (§4.1.4): a SHA-384
/// ticket offered beside the SHA-256 external key.
#[test]
fn a_retry_drops_the_psk_of_another_hash() {
    let store = Arc::new(MemorySessionStore::new(16));
    let client_store = Arc::clone(&store);
    let suites = [
        CipherSuite::Aes256GcmSha384,
        CipherSuite::ChaCha20Poly1305Sha256,
    ];
    let groups = [NamedGroup::X25519, NamedGroup::X25519MlKem768];
    let pair = psk_pair(
        true,
        |c| {
            c.session_store(client_store)
                .cipher_suites(&suites)
                .groups(&groups)
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.ticket_key(ticket_key(11)).cipher_suites(&suites),
    );
    let (first, _) = run(&pair, 500);
    assert_eq!(first.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
    let ticket = store.take(None).expect("a SHA-384 ticket");
    let ticket_identity = ticket.identity.clone();
    store.put(None, super::resumption::clone_ticket(&ticket));
    // A server that takes ChaCha20-Poly1305 and asks for another group.
    let other = psk_pair(
        true,
        |c| c,
        |s| {
            s.ticket_key(ticket_key(11))
                .cipher_suites(&[CipherSuite::ChaCha20Poly1305Sha256])
                .groups(&[NamedGroup::X25519MlKem768])
        },
    );
    let pair = Pair {
        server: other.server,
        ..pair
    };
    let holds = |bytes: &[u8], needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    let client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(510)), NOW);
    let mut client = client.expect("starts");
    let mut server = Connection::server(Arc::clone(&pair.server), Box::new(TestRng::new(511)));
    let hello = client.take_output();
    assert!(holds(&hello, &ticket_identity) && holds(&hello, IDENTITY));
    server.receive(&hello, NOW).expect("a HelloRetryRequest");
    client.receive(&server.take_output(), NOW).expect("retries");
    let second = client.take_output();
    assert!(!holds(&second, &ticket_identity), "the ticket is dropped");
    assert!(holds(&second, IDENTITY), "the external key stays");
    server.receive(&second, NOW).expect("answers");
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.hello_retried());
    assert_eq!(server.psk_identity(), Some(IDENTITY));
}

/// The SHA-384 key `-psk_session` makes of a session of
/// TLS_AES_256_GCM_SHA384.
const KEY384: [u8; 48] = [0x38; 48];

fn psk384() -> ExternalPsk {
    ExternalPsk::with_suite(IDENTITY, &KEY384, CipherSuite::Aes256GcmSha384).expect("a key")
}

/// A client and a server of TLS 1.3 alone that share `IDENTITY`'s SHA-384
/// key as their TLS 1.3 key, beside the SHA-256 one of `psk_pair` on the
/// server's side when `both` (as `-psk` beside `-psk_session`).
fn psk384_pair(
    certified: bool,
    both: bool,
    client: impl FnOnce(ClientConfigBuilder) -> ClientConfigBuilder,
) -> Pair {
    let tls13 = [ProtocolVersion::Tls13];
    let client = |c: ClientConfigBuilder| client(c.protocol_versions(&tls13).tls13_psk(psk384()));
    let server = |s: ServerConfigBuilder| {
        let s = s.protocol_versions(&tls13).tls13_psk(psk384());
        if both { s.psk(psk(IDENTITY, &KEY)) } else { s }
    };
    if certified {
        return pair_with(ml_dsa_key(50), client, server);
    }
    let mut pair = pair_with(ml_dsa_key(50), client, |s| s);
    let config = server(ServerConfig::builder(Vec::new()).key_log(pair.server_log.clone()));
    pair.server = Arc::new(config.build().expect("a server of its PSK alone"));
    pair
}

#[test]
fn a_sha_384_external_key_runs_under_the_sha_384_suite() {
    // Its binder, early secret, and the key schedule after it run under
    // SHA-384 (§4.3.11, §7.1); the server takes it with or without a
    // certificate.
    for certified in [true, false] {
        let pair = psk384_pair(certified, false, |c| {
            c.cipher_suites(&[CipherSuite::Aes256GcmSha384, CipherSuite::Aes128GcmSha256])
        });
        let (client, server) = run(&pair, 600);
        for side in [&client, &server] {
            assert_eq!(side.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
            assert!(side.is_resumed(), "{certified}");
            assert_eq!(side.psk_identity(), Some(IDENTITY));
        }
        assert!(client.peer_certificates().is_empty(), "no certificate");
        assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
    }
}

#[test]
fn a_sha_384_external_key_resumes_with_the_default_suites() {
    // The default order puts ChaCha20-Poly1305 first, and a server that
    // follows the client's order, as `s_server` and OpenSSL's do, would
    // pass the key over for it, or with no certificate refuse it; the
    // client puts the key's hash first.
    let tls13 = [ProtocolVersion::Tls13];
    let client = |c: ClientConfigBuilder| c.protocol_versions(&tls13).tls13_psk(psk384());
    let server = |s: ServerConfigBuilder| {
        s.protocol_versions(&tls13)
            .tls13_psk(psk384())
            .server_preference(false)
    };
    let certified = pair_with(ml_dsa_key(50), client, server);
    let mut keyless = pair_with(ml_dsa_key(50), client, |s| s);
    let config = server(ServerConfig::builder(Vec::new())).build();
    keyless.server = Arc::new(config.expect("a server of its PSK alone"));
    for (pair, certified) in [(certified, true), (keyless, false)] {
        let (client, server) = run(&pair, 605);
        for side in [&client, &server] {
            assert_eq!(side.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
            assert!(side.is_resumed(), "{certified}");
            assert_eq!(side.psk_identity(), Some(IDENTITY));
        }
    }
    // A SHA-256 key keeps the configured order of the SHA-256 suites.
    let pair = psk_pair(true, |c| c, |s| s.server_preference(false));
    let (client, _) = run(&pair, 607);
    assert!(client.is_resumed());
    assert_eq!(
        client.cipher_suite(),
        Some(CipherSuite::ChaCha20Poly1305Sha256)
    );
}

#[test]
fn the_default_order_chooses_a_suite_of_a_held_key_s_hash() {
    // ADR 0011's order puts ChaCha20-Poly1305 first; a server holding the
    // SHA-384 key a client offers chooses a suite of that hash instead,
    // with a certificate or without one, which could serve nothing else.
    for certified in [true, false] {
        let pair = psk384_pair(certified, false, |c| c);
        let (client, server) = run(&pair, 670);
        for side in [&client, &server] {
            assert_eq!(side.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
            assert!(side.is_resumed(), "{certified}");
            assert_eq!(side.psk_identity(), Some(IDENTITY));
        }
    }
    // Otherwise the default order holds: ChaCha20-Poly1305 for a SHA-256
    // key, and for a client that offers no key.
    let pair = psk_pair(true, |c| c, |s| s);
    let (client, _) = run(&pair, 675);
    assert!(client.is_resumed());
    assert_eq!(
        client.cipher_suite(),
        Some(CipherSuite::ChaCha20Poly1305Sha256)
    );
    let pair = psk384_pair(true, false, |c| {
        c.tls13_psk(
            ExternalPsk::with_suite(b"other", &KEY384, CipherSuite::Aes256GcmSha384)
                .expect("a key"),
        )
    });
    let (client, _) = run(&pair, 680);
    assert!(!client.is_resumed());
    assert_eq!(
        client.cipher_suite(),
        Some(CipherSuite::ChaCha20Poly1305Sha256)
    );
    // An order a caller chose stays as it is: the server's own, as
    // OpenSSL's `-serverpref`, passes the key over for ChaCha20-Poly1305.
    let tls13 = [ProtocolVersion::Tls13];
    let pair = pair_with(
        ml_dsa_key(50),
        |c| c.protocol_versions(&tls13).tls13_psk(psk384()),
        |s| {
            s.protocol_versions(&tls13)
                .tls13_psk(psk384())
                .server_preference(true)
        },
    );
    let (client, _) = run(&pair, 685);
    assert!(!client.is_resumed());
    assert_eq!(
        client.cipher_suite(),
        Some(CipherSuite::ChaCha20Poly1305Sha256)
    );
}

#[test]
fn an_empty_key_runs_tls_1_3_when_made_with_its_suite() {
    // As OpenSSL takes a session file's empty master secret for
    // `-psk_session`, with a server that follows the client's order as
    // `s_server` does; a key of both versions must not be empty.
    assert!(matches!(
        ExternalPsk::new(IDENTITY, &[]),
        Err(crate::Error::InvalidConfig)
    ));
    let empty =
        || ExternalPsk::with_suite(IDENTITY, &[], CipherSuite::Aes256GcmSha384).expect("empty");
    let tls13 = [ProtocolVersion::Tls13];
    let mut pair = pair_with(
        ml_dsa_key(50),
        |c| c.protocol_versions(&tls13).tls13_psk(empty()),
        |s| s,
    );
    let server = ServerConfig::builder(Vec::new())
        .protocol_versions(&tls13)
        .tls13_psk(empty())
        .server_preference(false)
        .key_log(pair.server_log.clone())
        .build();
    pair.server = Arc::new(server.expect("a server of its PSK alone"));
    let (client, server) = run(&pair, 615);
    for side in [&client, &server] {
        assert!(side.is_resumed());
        assert_eq!(side.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
    }
    assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
}

#[test]
fn a_key_of_another_hash_than_the_suite_is_passed_over_or_refused() {
    // The server picks the suite first: under a SHA-256 suite a SHA-384
    // key is passed over for a full handshake, and a server without a
    // certificate refuses it as a wrong key, with decrypt_error, as
    // OpenSSL 4.1.1's does.
    let sha256 = |c: ClientConfigBuilder| c.cipher_suites(&[CipherSuite::Aes128GcmSha256]);
    let pair = psk384_pair(true, false, sha256);
    let (client, _) = run(&pair, 610);
    assert!(!client.is_resumed());
    assert_eq!(client.cipher_suite(), Some(CipherSuite::Aes128GcmSha256));
    let pair = psk384_pair(false, false, sha256);
    assert_eq!(outcome(&pair, 620), Some(51), "decrypt_error");
}

#[test]
fn keys_of_both_versions_put_sha_256_first_on_a_server_without_a_certificate() {
    // Not otherwise: a server of TLS 1.3 keys alone takes the client's
    // first suite, as OpenSSL's does with `-psk_session` alone.
    let sha384_first = [CipherSuite::Aes256GcmSha384, CipherSuite::Aes128GcmSha256];
    let pair = psk_pair(false, |c| c.cipher_suites(&sha384_first), |s| s);
    let (client, _) = run(&pair, 630);
    assert_eq!(client.cipher_suite(), Some(CipherSuite::Aes128GcmSha256));
    let pair = psk384_pair(false, false, |c| c.cipher_suites(&sha384_first));
    let (client, _) = run(&pair, 640);
    assert_eq!(client.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
    // With both, under the client's order, as `s_server`'s, the SHA-256
    // suite comes first and the server's TLS 1.3 key, the SHA-384 one,
    // which it looks up first, fails as a wrong key.
    let tls13 = [ProtocolVersion::Tls13];
    let mut pair = psk384_pair(false, true, |c| c.cipher_suites(&sha384_first));
    let server = ServerConfig::builder(Vec::new())
        .protocol_versions(&tls13)
        .tls13_psk(psk384())
        .psk(psk(IDENTITY, &KEY))
        .server_preference(false)
        .build();
    pair.server = Arc::new(server.expect("a server of its PSKs alone"));
    assert_eq!(outcome(&pair, 650), Some(51), "decrypt_error");
    // The library's default order puts that key's hash first instead, and
    // it resumes.
    let pair = psk384_pair(false, true, |c| c.cipher_suites(&sha384_first));
    let (client, _) = run(&pair, 652);
    assert!(client.is_resumed());
    assert_eq!(client.cipher_suite(), Some(CipherSuite::Aes256GcmSha384));
    // With a certificate the client's SHA-384 suite serves, and the TLS
    // 1.3 key, looked up first, resumes.
    let pair = psk384_pair(true, true, |c| c.cipher_suites(&sha384_first));
    let (client, _) = run(&pair, 655);
    assert!(client.is_resumed());
    // A preference, not a filter: a client of SHA-384 alone gets it, and
    // the SHA-256 key fails as a wrong one.
    let pair = psk_pair(
        false,
        |c| c.cipher_suites(&[CipherSuite::Aes256GcmSha384]),
        |s| s,
    );
    assert_eq!(outcome(&pair, 660), Some(51), "decrypt_error");
}

#[test]
fn a_tls_1_3_key_takes_the_place_of_the_shared_one_in_tls_1_3_alone() {
    // The client offers its TLS 1.3 key and not the shared one, which
    // still runs TLS 1.2's PSK suites; a server of TLS 1.3 keys alone runs
    // none of those.
    let pair = psk384_pair(true, false, |c| c.psk(psk(b"other", &KEY)));
    let client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(670)), NOW);
    let hello = client.expect("starts").take_output();
    assert!(hello.windows(IDENTITY.len()).any(|w| w == IDENTITY));
    assert!(!hello.windows(5).any(|w| w == b"other"));
    let tls12 = [ProtocolVersion::Tls12];
    let mut pair = pair_with(
        ml_dsa_key(50),
        |c| c.protocol_versions(&tls12).psk(psk(IDENTITY, &KEY384)),
        |s| s,
    );
    let config = ServerConfig::builder(Vec::new()).tls13_psk(psk384());
    pair.server = Arc::new(config.build().expect("a server of its TLS 1.3 key alone"));
    assert_eq!(
        outcome(&pair, 680),
        Some(40),
        "handshake_failure: no PSK suite"
    );
}
