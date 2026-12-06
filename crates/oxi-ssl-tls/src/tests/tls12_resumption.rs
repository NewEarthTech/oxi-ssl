//! TLS 1.2 session resumption over memory: by ticket (RFC 5077) and by
//! session ID, the extended master secret it requires (RFC 7627 §5.3), what
//! keeps a session from resuming, the server's session cache, and the
//! refusals of a resumption gone wrong.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::refusals::{find, records, rewrite_client_hello, rewrite_server_hello};
use super::tls12::{TLS12, key_for, test_psk};
use super::{NOW, Pair, connect, pair_with, pump, pump_at};
use crate::extension::{EXTENDED_MASTER_SECRET, SESSION_TICKET};
use crate::message::kind;
use crate::resumption::{MemorySessionCache, Session12, SessionCache};
use crate::tls12::prf::MasterSecret;
use crate::{
    AlertDescription, ClientAuth, Connection, Error, MemorySessionStore, ServerConfigBuilder,
    SessionStore, TicketKey, Tls12CipherSuite, UnixTime,
};

const SUITE: Tls12CipherSuite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;

/// A TLS 1.2 client with a session store, tickets on or off, and a server
/// of TLS 1.2 alone with a fixed ticket key, set up further by `server`.
fn resumable12(
    suite: Tls12CipherSuite,
    tickets: bool,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> (Pair, Arc<MemorySessionStore>) {
    let store = Arc::new(MemorySessionStore::new(8));
    let pair = sharing(&store, "localhost", suite, tickets, server);
    (pair, store)
}

/// [`resumable12`] with the client keeping its sessions in `store`, under
/// `name`. The server's key and certificate are the same for every pair of
/// one suite, so a session made with one pair can be offered to another.
fn sharing(
    store: &Arc<MemorySessionStore>,
    name: &str,
    suite: Tls12CipherSuite,
    tickets: bool,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> Pair {
    let client_store = Arc::clone(store);
    pair_with(
        key_for(suite),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(test_psk())
                .server_name(name)
                .session_store(client_store)
                .tls12_session_tickets(tickets)
        },
        |s| {
            server(
                s.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[suite])
                    .psk(test_psk())
                    .ticket_key(TicketKey::new([3; 16], &[4; 32])),
            )
        },
    )
}

/// A handshake at `now` on both clocks, which must complete.
fn handshake_at(pair: &Pair, seed: u64, now: UnixTime) -> (Connection, Connection) {
    let client = Connection::client(
        Arc::clone(&pair.client),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(seed)),
        now,
    )
    .expect("client starts");
    let mut server = Connection::server(
        Arc::clone(&pair.server),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(seed + 1)),
    );
    let mut client = client;
    pump_at(&mut client, &mut server, now).expect("handshake");
    assert!(client.is_connected(), "client: {:?}", client.error());
    assert!(server.is_connected(), "server: {:?}", server.error());
    (client, server)
}

fn handshake(pair: &Pair, seed: u64) -> (Connection, Connection) {
    handshake_at(pair, seed, NOW)
}

/// The master secret of each `CLIENT_RANDOM` line in `log`.
fn masters(lines: &[alloc::string::String]) -> Vec<&str> {
    lines
        .iter()
        .map(|line| line.rsplit(' ').next().expect("a secret"))
        .collect()
}

#[test]
fn a_session_resumes_by_ticket_and_by_session_id_with_every_key_exchange() {
    for suite in [
        Tls12CipherSuite::EcdheEcdsaAes128GcmSha256,
        Tls12CipherSuite::RsaAes128CbcSha,
        Tls12CipherSuite::PskAes128Ccm8,
        Tls12CipherSuite::EcdhePskChaCha20Poly1305,
        Tls12CipherSuite::RsaPskAes256GcmSha384,
    ] {
        for tickets in [true, false] {
            let (pair, store) = resumable12(suite, tickets, |s| s);
            let (full_client, full_server) = handshake(&pair, 10);
            assert!(!full_client.is_resumed() && !full_server.is_resumed());
            assert_eq!(store.len(), 1, "{suite:?} {tickets}: one session kept");
            let (mut client, mut server) = handshake(&pair, 20);
            for side in [&client, &server] {
                assert!(side.is_resumed(), "{suite:?} {tickets}");
                assert_eq!(side.tls12_cipher_suite(), Some(suite));
                assert!(side.extended_master_secret());
                assert_eq!(side.psk_identity(), full_server.psk_identity());
            }
            assert_eq!(server.server_name(), Some("localhost"));
            assert_eq!(
                client.peer_certificates().len(),
                full_client.peer_certificates().len()
            );
            let message = b"after a resumption";
            assert_eq!(
                super::tls12::carry(&mut client, &mut server, message),
                message
            );
            // One master secret, two connections, the same on both sides.
            let client_lines = pair.client_log.sorted();
            assert_eq!(client_lines, pair.server_log.sorted());
            let secrets = masters(&client_lines);
            assert_eq!(secrets.len(), 2);
            assert_eq!(secrets[0], secrets[1], "{suite:?} {tickets}");
            // The session goes back to the store, to be resumed again.
            assert_eq!(store.len(), 1);
            let (third, _) = handshake(&pair, 30);
            assert!(third.is_resumed(), "{suite:?} {tickets}: resumed again");
        }
    }
}

#[test]
fn a_ticket_session_carries_a_ticket_and_an_id_session_does_not() {
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 40);
    let session = store.take_tls12(Some("localhost")).expect("a session");
    assert!(session.ticket.is_some() && session.id.is_empty());
    assert_eq!(session.lifetime(), 7200);
    assert_eq!(session.suite(), SUITE);
    let (pair, store) = resumable12(SUITE, false, |s| s);
    handshake(&pair, 41);
    let session = store.take_tls12(Some("localhost")).expect("a session");
    assert!(session.ticket.is_none());
    assert_eq!(session.id.len(), 32);
}

#[test]
fn no_session_is_kept_without_the_extended_master_secret() {
    for (client_ems, server_ems) in [(false, true), (true, false)] {
        let store = Arc::new(MemorySessionStore::new(8));
        let client_store = Arc::clone(&store);
        let pair = pair_with(
            key_for(SUITE),
            |c| {
                c.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[SUITE])
                    .session_store(client_store)
                    .extended_master_secret(client_ems)
            },
            |s| {
                s.protocol_versions(TLS12)
                    .extended_master_secret(server_ems)
            },
        );
        let (client, _) = handshake(&pair, 50);
        assert!(!client.extended_master_secret());
        assert!(store.is_empty(), "{client_ems} {server_ems}");
        let (client, _) = handshake(&pair, 51);
        assert!(!client.is_resumed());
    }
}

#[test]
fn a_session_does_not_resume_once_expired_or_under_another_name_or_key() {
    // Past its lifetime, on the client's clock and on the server's.
    let (pair, store) = resumable12(SUITE, true, |s| s.ticket_lifetime(100));
    handshake(&pair, 60);
    assert_eq!(store.len(), 1);
    let (client, _) = handshake_at(&pair, 61, UnixTime(NOW.0 + 101));
    assert!(!client.is_resumed());
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 62);
    let mut session = store.take_tls12(Some("localhost")).expect("a session");
    session.state.lifetime = 10_000;
    store.put_tls12(Some("localhost"), session);
    let (client, _) = handshake_at(&pair, 63, UnixTime(NOW.0 + 7201));
    assert!(!client.is_resumed(), "the server's lifetime counts too");

    // A ticket the server can no longer open: another key.
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 64);
    let other = sharing(&store, "localhost", SUITE, true, |s| {
        s.ticket_key(TicketKey::new([9; 16], &[9; 32]))
    });
    let (client, _) = handshake(&other, 65);
    assert!(!client.is_resumed());
}

#[test]
fn a_session_under_another_server_name_is_not_resumed() {
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 70);
    let session = store.take_tls12(Some("localhost")).expect("a session");
    // The same session offered under another name: the server sees the
    // name differ from the session's and runs a full handshake (RFC 6066
    // §3).
    let renamed_store = Arc::new(MemorySessionStore::new(4));
    renamed_store.put_tls12(Some("other.example"), session);
    let renamed = sharing(&renamed_store, "other.example", SUITE, true, |s| s);
    let (client, server) = handshake(&renamed, 71);
    assert!(!client.is_resumed() && !server.is_resumed());
}

#[test]
fn a_server_that_requires_a_client_certificate_resumes_only_a_session_with_one() {
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 80);
    assert_eq!(store.len(), 1);
    let session = store.take_tls12(Some("localhost")).expect("a session");
    let strict_store = Arc::new(MemorySessionStore::new(4));
    strict_store.put_tls12(Some("localhost"), session);
    let (certified, verifier) = super::identity(super::p256_key(81), 2);
    let strict = pair_with(
        key_for(SUITE),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[SUITE])
                .server_name("localhost")
                .session_store(strict_store)
                .client_certificate(certified)
        },
        |s| {
            s.protocol_versions(TLS12)
                .ticket_key(TicketKey::new([3; 16], &[4; 32]))
                .client_auth(ClientAuth::Required(verifier))
        },
    );
    let (client, server) = handshake(&strict, 82);
    assert!(
        !client.is_resumed(),
        "a full handshake, with the certificate"
    );
    assert_eq!(server.peer_certificates().len(), 1);
}

/// The first flight of a resumption with `pair`, after a full handshake
/// that made the session.
fn resuming_hello(pair: &Pair, seed: u64) -> (Connection, Connection, Vec<u8>) {
    handshake(pair, seed);
    let (mut client, server, _) = connect(clone_pair(pair), seed + 1);
    let hello = client.take_output();
    (client, server, hello)
}

fn clone_pair(pair: &Pair) -> Pair {
    Pair {
        client: Arc::clone(&pair.client),
        server: Arc::clone(&pair.server),
        client_log: Arc::clone(&pair.client_log),
        server_log: Arc::clone(&pair.server_log),
    }
}

#[test]
fn a_client_hello_that_offers_a_session_without_the_extended_master_secret_is_refused() {
    for tickets in [true, false] {
        let (pair, _) = resumable12(SUITE, tickets, |s| s);
        let (_, mut server, hello) = resuming_hello(&pair, 90);
        let stripped = rewrite_client_hello(&hello, |extensions| {
            let at = find(extensions, EXTENDED_MASTER_SECRET);
            extensions.remove(at);
        });
        assert_eq!(
            server.receive(&stripped, NOW),
            Err(Error::ExtendedMasterSecretRequired),
            "{tickets}"
        );
        let alert = records(&server.take_output()).pop().expect("an alert");
        assert_eq!(alert.1, [2, AlertDescription::HandshakeFailure.code()]);
    }
}

#[test]
fn a_server_hello_that_resumes_without_the_extended_master_secret_is_refused() {
    let (pair, _) = resumable12(SUITE, true, |s| s);
    let (mut client, mut server, hello) = resuming_hello(&pair, 100);
    server.receive(&hello, NOW).expect("resumes");
    let flight = rewrite_server_hello(&server.take_output(), |hello| {
        let at = find(&hello.extensions, EXTENDED_MASTER_SECRET);
        hello.extensions.remove(at);
    });
    assert_eq!(
        client.receive(&flight, NOW),
        Err(Error::ExtendedMasterSecretRequired)
    );
}

#[test]
fn a_resumption_in_another_suite_or_an_unoffered_echo_is_illegal_parameter() {
    let suites = [SUITE, Tls12CipherSuite::EcdheEcdsaAes256GcmSha384];
    let store = Arc::new(MemorySessionStore::new(8));
    let client_store = Arc::clone(&store);
    let pair = pair_with(
        key_for(SUITE),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&suites)
                .session_store(client_store)
        },
        |s| s.protocol_versions(TLS12),
    );
    let (mut client, mut server, hello) = resuming_hello(&pair, 110);
    server.receive(&hello, NOW).expect("resumes");
    let flight = rewrite_server_hello(&server.take_output(), |hello| {
        hello.suite = suites[1].code();
    });
    assert_eq!(client.receive(&flight, NOW), Err(Error::IllegalParameter));

    // A server that echoes a session ID the client did not offer a
    // session under: the random ID of a client of both versions.
    let pair = pair_with(key_for(SUITE), |c| c, |s| s.protocol_versions(TLS12));
    let (mut client, mut server, _) = connect(pair, 112);
    let hello = client.take_output();
    let offered = crate::message::ClientHello::decode(&records(&hello)[0].1[4..])
        .expect("a hello")
        .session_id
        .to_vec();
    server.receive(&hello, NOW).expect("answers");
    let flight = rewrite_server_hello(&server.take_output(), |hello| {
        hello.session_id.clone_from(&offered);
    });
    assert_eq!(client.receive(&flight, NOW), Err(Error::IllegalParameter));
}

/// A NewSessionTicket in the clear with a ticket of `len` bytes.
fn ticket_record(len: usize) -> Vec<u8> {
    let message = crate::tls12::message::NewSessionTicket12 {
        lifetime_hint: 60,
        ticket: &alloc::vec![7; len],
    }
    .encode()
    .expect("encodes");
    super::refusals::record(22, &message)
}

#[test]
fn a_new_session_ticket_not_announced_or_out_of_place_is_refused() {
    // After a ServerHello without session_ticket, from a client that asked
    // for none: a ticket before the server's change_cipher_spec.
    let (pair, _) = resumable12(SUITE, false, |s| s);
    let (mut client, mut server, _) = connect(clone_pair(&pair), 120);
    server.receive(&client.take_output(), NOW).expect("hello");
    client
        .receive(&server.take_output(), NOW)
        .expect("the server's flight");
    server
        .receive(&client.take_output(), NOW)
        .expect("the client's flight");
    let mut reply = ticket_record(16);
    reply.extend(server.take_output());
    assert_eq!(client.receive(&reply, NOW), Err(Error::UnexpectedMessage));

    // In the server's first flight, before ServerHelloDone.
    let (pair, _) = resumable12(SUITE, true, |s| s);
    let (mut client, mut server, _) = connect(clone_pair(&pair), 121);
    server.receive(&client.take_output(), NOW).expect("hello");
    let flight = server.take_output();
    let mut out = Vec::new();
    for (at, (content_type, fragment)) in records(&flight).into_iter().enumerate() {
        if at == 1 {
            out.extend(ticket_record(16));
        }
        out.extend(super::refusals::record(content_type, &fragment));
    }
    assert_eq!(client.receive(&out, NOW), Err(Error::UnexpectedMessage));

    // A server that announces a ticket and sends none.
    let (mut client, mut server, _) = connect(clone_pair(&pair), 122);
    server.receive(&client.take_output(), NOW).expect("hello");
    client
        .receive(&server.take_output(), NOW)
        .expect("the server's flight");
    server
        .receive(&client.take_output(), NOW)
        .expect("the client's flight");
    let reply = server.take_output();
    assert_eq!(records(&reply)[0].1[0], kind::NEW_SESSION_TICKET);
    let without_ticket: Vec<u8> = records(&reply)
        .into_iter()
        .skip(1)
        .flat_map(|(content_type, fragment)| super::refusals::record(content_type, &fragment))
        .collect();
    assert_eq!(
        client.receive(&without_ticket, NOW),
        Err(Error::UnexpectedMessage)
    );
}

#[test]
fn a_ticket_of_the_other_version_is_passed_over() {
    use crate::ProtocolVersion;
    // A TLS 1.3 ticket in a TLS 1.2 session_ticket extension, from a server
    // whose ticket key sealed it: the kinds differ, and the handshake is a
    // full one.
    let store = Arc::new(MemorySessionStore::new(8));
    let client_store = Arc::clone(&store);
    let pair = pair_with(
        key_for(SUITE),
        |c| c.session_store(client_store),
        |s| s.ticket_key(TicketKey::new([3; 16], &[4; 32])),
    );
    let (mut client, mut server, pair) = connect(pair, 130);
    pump(&mut client, &mut server).expect("TLS 1.3");
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::Tls13));
    let ticket = store.take(None).expect("a TLS 1.3 ticket");
    let (mut client, mut server, _) = connect(clone_pair(&pair), 132);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        extensions.retain(|(code, _)| {
            ![
                crate::extension::SUPPORTED_VERSIONS,
                crate::extension::KEY_SHARE,
                crate::extension::PSK_KEY_EXCHANGE_MODES,
            ]
            .contains(code)
        });
        let at = find(extensions, SESSION_TICKET);
        extensions[at].1.clone_from(&ticket.identity);
    });
    server
        .receive(&hello, NOW)
        .expect("a full TLS 1.2 handshake");
    let flight = records(&server.take_output());
    assert_eq!(
        flight[1].1[0],
        kind::CERTIFICATE,
        "a full handshake's flight"
    );
    assert!(!server.is_resumed());
}

#[test]
fn the_session_cache_keeps_a_bounded_number_and_drops_the_expired() {
    let suite = SUITE;
    let session = |seed: u8| Session12 {
        suite,
        master: MasterSecret::from_slice(suite, &[seed; 48]).expect("48 bytes"),
        issued: NOW,
        lifetime: 100,
        server_name: None,
        psk_identity: None,
        peer_chain: Vec::new(),
    };
    let cache = MemorySessionCache::new(2);
    cache.put([1; 32], session(1));
    cache.put([2; 32], session(2));
    cache.put([3; 32], session(3));
    assert_eq!(cache.len(), 2, "the oldest pushed out");
    assert!(cache.get(&[1; 32], NOW).is_none());
    let found = cache.get(&[3; 32], NOW).expect("kept");
    assert_eq!(found.master.as_bytes(), &[3; 48]);
    assert!(
        cache.get(&[3; 31], NOW).is_none(),
        "an ID of another length"
    );
    assert!(cache.get(&[2; 32], UnixTime(NOW.0 + 101)).is_none());
    assert_eq!(cache.len(), 1, "the expired dropped");
    assert!(cache.get(&[3; 32], UnixTime(NOW.0 + 100)).is_some());
    let none = MemorySessionCache::new(0);
    none.put([1; 32], session(1));
    assert_eq!(none.len(), 0);
}

#[test]
fn a_server_without_a_cache_or_tickets_keeps_no_session() {
    let (pair, store) = resumable12(SUITE, false, |s| s.session_cache_size(0));
    let (client, _) = handshake(&pair, 140);
    assert!(store.is_empty(), "no ID, no ticket");
    assert!(!client.is_resumed());
    let (pair, store) = resumable12(SUITE, true, |s| s.num_tickets(0).session_cache_size(0));
    handshake(&pair, 141);
    assert!(store.is_empty());
}

#[test]
fn a_ticket_whose_clear_header_was_changed_is_passed_over() {
    // The kind and suite travel in the clear but under the tag: a ticket
    // with another suite written in does not open.
    let suites = [SUITE, Tls12CipherSuite::EcdheEcdsaAes256GcmSha384];
    let store = Arc::new(MemorySessionStore::new(8));
    let client_store = Arc::clone(&store);
    let pair = pair_with(
        key_for(SUITE),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&suites)
                .session_store(client_store)
        },
        |s| s.protocol_versions(TLS12),
    );
    handshake(&pair, 150);
    let mut session = store.take_tls12(None).expect("a session");
    let ticket = session.ticket.as_mut().expect("a ticket");
    // name 16, nonce 12, kind 1, then the suite.
    ticket[29..31].copy_from_slice(&suites[1].code().to_be_bytes());
    store.put_tls12(None, session);
    let (client, server) = handshake(&pair, 151);
    assert!(!client.is_resumed() && !server.is_resumed());
}
