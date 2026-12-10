//! TLS 1.2 session resumption over memory: by ticket (RFC 5077) and by
//! session ID, the extended master secret it requires (RFC 7627 §5.3), what
//! keeps a session from resuming, the server's session cache, and the
//! refusals of a resumption gone wrong.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::refusals::{find, record, records, rewrite_client_hello, rewrite_server_hello};
use super::tls12::{TLS12, key_for, test_psk};
use super::{NOW, Pair, connect, pair_with, pump, pump_at};
use crate::extension::{EXTENDED_MASTER_SECRET, SESSION_TICKET};
use crate::message::kind;
use crate::resumption::{Cached, MemorySessionCache, Session12, SessionCache};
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
        |s| s.protocol_versions(TLS12).tls12_cipher_suites(&suites),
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
    crate::resumption::opened::take();
    server
        .receive(&hello, NOW)
        .expect("a full TLS 1.2 handshake");
    assert_eq!(
        crate::resumption::opened::take(),
        (0, 0),
        "a ticket of the other kind is not even opened"
    );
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
        peer_chain: Vec::new().into(),
    };
    let cache = MemorySessionCache::new(2);
    cache.put([1; 32], Cached::Tls12(session(1)));
    cache.put([2; 32], Cached::Tls12(session(2)));
    cache.put([3; 32], Cached::Tls12(session(3)));
    assert_eq!(cache.len(), 2, "the oldest pushed out");
    assert_eq!(cache.overflows(), 1);
    assert!(cache.get(&[1; 32], NOW).is_none());
    assert!(!cache.contains(&[1; 32]) && cache.contains(&[3; 32]));
    let Some(Cached::Tls12(found)) = cache.get(&[3; 32], NOW) else {
        panic!("kept");
    };
    assert_eq!(found.master.as_bytes(), &[3; 48]);
    assert!(
        cache.get(&[3; 31], NOW).is_none(),
        "an ID of another length"
    );
    assert_eq!(cache.timeouts(), 0, "none found expired yet");
    assert!(cache.get(&[2; 32], UnixTime(NOW.0 + 101)).is_none());
    assert_eq!(cache.len(), 1, "the expired dropped");
    assert_eq!(cache.timeouts(), 1);
    assert!(cache.get(&[3; 32], UnixTime(NOW.0 + 100)).is_some());
    let none = MemorySessionCache::new(0);
    none.put([1; 32], Cached::Tls12(session(1)));
    assert_eq!(none.len(), 0);
}

#[test]
fn a_server_without_a_cache_or_tickets_keeps_no_session() {
    let (pair, store) = resumable12(SUITE, false, |s| s.session_cache_size(0));
    let (client, _) = handshake(&pair, 140);
    assert!(store.is_empty(), "no ID, no ticket");
    assert!(!client.is_resumed());
    let (pair, store) = resumable12(SUITE, true, |s| {
        s.stateful_tickets(true).session_cache_size(0)
    });
    handshake(&pair, 141);
    assert!(store.is_empty());
    // num_tickets is TLS 1.3's count, as OpenSSL's is: TLS 1.2 still
    // issues its ticket.
    let (pair, store) = resumable12(SUITE, true, |s| s.num_tickets(0).session_cache_size(0));
    handshake(&pair, 142);
    assert_eq!(store.len(), 1, "a ticket");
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
        |s| s.protocol_versions(TLS12).tls12_cipher_suites(&suites),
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

/// The server's `change_cipher_spec` and Finished after the handshake
/// messages `transcript`, sealed under the keys of `master` (RFC 5246
/// §7.4.9): what a server that had sent a changed flight would send.
fn server_finished(
    master: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    transcript: &[u8],
) -> Vec<u8> {
    use crate::ContentType;
    use crate::tls12::prf::FinishedLabel;
    let master = MasterSecret::from_bytes(SUITE, master);
    let hash = crate::transcript::TranscriptHash::of(SUITE.prf_hash(), transcript);
    let verify_data = master
        .verify_data(FinishedLabel::Server, hash.as_bytes())
        .expect("verify_data");
    let block = master
        .key_block(
            SUITE,
            client_random.try_into().expect("32 bytes"),
            server_random.try_into().expect("32 bytes"),
        )
        .expect("a key block");
    let mut sealer =
        crate::tls12::record::Sealer12::new(SUITE, block.direction(false), false, &[5; 16])
            .expect("a sealer");
    let mut out = record(20, &[1]);
    let mut finished = alloc::vec![kind::FINISHED, 0, 0, 12];
    finished.extend_from_slice(&verify_data);
    sealer
        .seal(ContentType::Handshake, &finished, &mut out)
        .expect("seals");
    out
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// The handshake messages the records of `bytes` carry, up to the first
/// record that is not a handshake record.
fn clear_messages(bytes: &[u8]) -> Vec<u8> {
    records(bytes)
        .into_iter()
        .take_while(|(content_type, _)| *content_type == 22)
        .flat_map(|(_, fragment)| fragment)
        .collect()
}

#[test]
fn a_client_keeps_no_session_from_a_server_that_issued_one_without_the_extended_master_secret() {
    // A server that gives a session ID to a handshake without the extended
    // master secret, as OpenSSL does: the ServerHello of one that offers
    // it, stripped of it, and the server's Finished made again over that.
    let (pair, store) = resumable12(SUITE, false, |s| s);
    let (mut client, mut server, pair) = connect(pair, 160);
    let hello = client.take_output();
    server.receive(&hello, NOW).expect("hello");
    let first = rewrite_server_hello(&server.take_output(), |hello| {
        assert_eq!(hello.session_id.len(), 32, "a session ID");
        let at = find(&hello.extensions, EXTENDED_MASTER_SECRET);
        hello.extensions.remove(at);
    });
    client.receive(&first, NOW).expect("the server's flight");
    assert!(!client.extended_master_secret());
    let second = client.take_output();
    let line = pair
        .client_log
        .sorted()
        .into_iter()
        .find(|line| line.starts_with("CLIENT_RANDOM "))
        .expect("a CLIENT_RANDOM line");
    let master = unhex(masters(&[line])[0]);
    let client_random = &records(&hello)[0].1[6..38];
    let server_random = &records(&first)[0].1[6..38];
    let mut client_finished = records(&second).pop().expect("Finished").1;
    let block = MasterSecret::from_bytes(SUITE, &master)
        .key_block(
            SUITE,
            client_random.try_into().expect("32 bytes"),
            server_random.try_into().expect("32 bytes"),
        )
        .expect("a key block");
    let range = crate::tls12::record::Opener12::new(SUITE, block.direction(true), false)
        .expect("an opener")
        .open(crate::ContentType::Handshake.code(), &mut client_finished)
        .expect("opens");
    let transcript = [
        clear_messages(&hello),
        clear_messages(&first),
        clear_messages(&second),
        client_finished[range].to_vec(),
    ]
    .concat();
    let reply = server_finished(&master, client_random, server_random, &transcript);
    client.receive(&reply, NOW).expect("the server's Finished");
    assert!(client.is_connected());
    assert!(
        store.is_empty(),
        "no session without the extended master secret"
    );
}

#[test]
fn a_ticket_renewed_on_resumption_replaces_the_one_offered() {
    // A server that renews the ticket it resumes (RFC 5077 §3.1):
    // session_ticket in its ServerHello and a NewSessionTicket before its
    // change_cipher_spec, both covered by its Finished. Neither oxi-ssl's
    // server nor OpenSSL's renews one, so the flight is made here.
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 170);
    let session = store.take_tls12(Some("localhost")).expect("a session");
    let master = session.state.master.as_bytes().to_vec();
    store.put_tls12(Some("localhost"), session);
    let (mut client, mut server, _) = connect(clone_pair(&pair), 171);
    let hello = client.take_output();
    server.receive(&hello, NOW).expect("resumes");
    assert!(server.is_resumed());
    let renewed = rewrite_server_hello(&server.take_output(), |hello| {
        hello.extensions.push((SESSION_TICKET, Vec::new()));
    });
    let server_hello = records(&renewed).swap_remove(0).1;
    let new_ticket = [0x7e; 40];
    let ticket = crate::tls12::message::NewSessionTicket12 {
        lifetime_hint: 600,
        ticket: &new_ticket,
    }
    .encode()
    .expect("encodes");
    let transcript = [clear_messages(&hello), server_hello.clone(), ticket.clone()].concat();
    let mut flight = record(22, &server_hello);
    flight.extend(record(22, &ticket));
    flight.extend(server_finished(
        &master,
        &records(&hello)[0].1[6..38],
        &server_hello[6..38],
        &transcript,
    ));
    client.receive(&flight, NOW).expect("the renewed flight");
    assert!(client.is_connected() && client.is_resumed());
    let kept = store
        .take_tls12(Some("localhost"))
        .expect("the session, put back");
    assert_eq!(kept.ticket.as_deref(), Some(&new_ticket[..]));
    assert_eq!(kept.lifetime(), 600);
}

#[test]
fn a_new_session_ticket_with_bytes_after_its_ticket_is_decode_error() {
    let (pair, _) = resumable12(SUITE, true, |s| s);
    let (mut client, mut server, _) = connect(pair, 180);
    server.receive(&client.take_output(), NOW).expect("hello");
    client
        .receive(&server.take_output(), NOW)
        .expect("the server's flight");
    server
        .receive(&client.take_output(), NOW)
        .expect("the client's flight");
    let mut reply = records(&server.take_output());
    let ticket = &mut reply[0].1;
    assert_eq!(ticket[0], kind::NEW_SESSION_TICKET);
    ticket.push(0);
    let len = u32::try_from(ticket.len() - 4).expect("fits");
    ticket[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    let reply: Vec<u8> = reply
        .into_iter()
        .flat_map(|(content_type, fragment)| record(content_type, &fragment))
        .collect();
    assert_eq!(client.receive(&reply, NOW), Err(Error::DecodeError));
}

#[test]
fn a_server_issues_no_session_without_the_extended_master_secret() {
    for (client_ems, server_ems) in [(false, true), (true, false)] {
        for tickets in [true, false] {
            let store = Arc::new(MemorySessionStore::new(8));
            let client_store = Arc::clone(&store);
            let pair = pair_with(
                key_for(SUITE),
                |c| {
                    c.protocol_versions(TLS12)
                        .tls12_cipher_suites(&[SUITE])
                        .session_store(client_store)
                        .tls12_session_tickets(tickets)
                        .extended_master_secret(client_ems)
                },
                |s| {
                    s.protocol_versions(TLS12)
                        .ticket_key(TicketKey::new([3; 16], &[4; 32]))
                        .extended_master_secret(server_ems)
                },
            );
            let (mut client, mut server, _) = connect(pair, 190);
            server.receive(&client.take_output(), NOW).expect("hello");
            let first = server.take_output();
            let mut answered = None;
            rewrite_server_hello(&first, |hello| {
                answered = Some((
                    hello.session_id.clone(),
                    hello
                        .extensions
                        .iter()
                        .any(|(code, _)| *code == SESSION_TICKET),
                ));
            });
            let (session_id, ticket) = answered.expect("a ServerHello");
            let case = (client_ems, server_ems, tickets);
            assert!(session_id.is_empty(), "{case:?}: no session ID");
            assert!(!ticket, "{case:?}: no ticket announced");
            client.receive(&first, NOW).expect("the server's flight");
            server
                .receive(&client.take_output(), NOW)
                .expect("the client's flight");
            let reply = records(&server.take_output());
            assert_eq!(reply[0].0, 20, "{case:?}: no NewSessionTicket");
        }
    }
}

#[test]
fn a_session_resumes_only_in_a_suite_both_sides_still_take() {
    let other = Tls12CipherSuite::EcdheEcdsaAes256GcmSha384;
    // The client leaves the session's suite out of its ClientHello.
    let store = Arc::new(MemorySessionStore::new(8));
    let client_store = Arc::clone(&store);
    let pair = pair_with(
        key_for(SUITE),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[SUITE, other])
                .session_store(client_store)
        },
        |s| {
            s.protocol_versions(TLS12)
                .tls12_cipher_suites(&[SUITE, other])
                .ticket_key(TicketKey::new([3; 16], &[4; 32]))
        },
    );
    let (client, _) = handshake(&pair, 200);
    assert_eq!(client.tls12_cipher_suite(), Some(SUITE));
    let (mut client, mut server, _) = connect(clone_pair(&pair), 201);
    let hello = super::refusals::rewrite_client_hello_parts(&client.take_output(), |parts| {
        parts.suites.retain(|&code| code != SUITE.code());
    });
    let _ = &mut client;
    server.receive(&hello, NOW).expect("a full handshake");
    let flight = records(&server.take_output());
    assert_eq!(flight[1].1[0], kind::CERTIFICATE, "a full handshake");
    assert!(!server.is_resumed());

    // The server no longer takes the session's suite.
    let store = Arc::new(MemorySessionStore::new(8));
    let pair = sharing(&store, "localhost", SUITE, true, |s| s);
    handshake(&pair, 202);
    let client_store = Arc::clone(&store);
    let narrower = pair_with(
        key_for(SUITE),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[SUITE, other])
                .server_name("localhost")
                .session_store(client_store)
        },
        |s| {
            s.protocol_versions(TLS12)
                .tls12_cipher_suites(&[other])
                .ticket_key(TicketKey::new([3; 16], &[4; 32]))
        },
    );
    let (client, server) = handshake(&narrower, 203);
    assert!(!client.is_resumed() && !server.is_resumed());
    assert_eq!(client.tls12_cipher_suite(), Some(other));
}

#[test]
fn a_server_without_the_extended_master_secret_resumes_no_session() {
    // A session made with the extended master secret, offered to a server
    // with the same ticket key that has it turned off: a full handshake,
    // not a resumption the client would refuse.
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 210);
    let plain = sharing(&store, "localhost", SUITE, true, |s| {
        s.extended_master_secret(false)
    });
    let (client, server) = handshake(&plain, 211);
    assert!(!client.is_resumed() && !server.is_resumed());
    assert!(!client.extended_master_secret());
}

#[test]
fn a_client_offers_no_session_past_its_lifetime() {
    // The client's clock alone: the server's lifetime is longer, so only
    // the client keeps the session from being offered.
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 220);
    let mut session = store.take_tls12(Some("localhost")).expect("a session");
    session.state.lifetime = 100;
    store.put_tls12(Some("localhost"), session);
    let client = Connection::client(
        Arc::clone(&pair.client),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(221)),
        UnixTime(NOW.0 + 101),
    )
    .expect("client starts");
    let mut client = client;
    let hello = client.take_output();
    let mut offered = None;
    rewrite_client_hello(&hello, |extensions| {
        offered = Some(extensions[find(extensions, SESSION_TICKET)].1.clone());
    });
    assert_eq!(
        offered,
        Some(Vec::new()),
        "an empty session_ticket: no ticket offered"
    );
}

#[test]
fn a_resumption_from_a_server_of_both_versions_carries_the_downgrade_sentinel() {
    // RFC 9846 §4.1.3: a server that could negotiate TLS 1.3 marks every
    // TLS 1.2 ServerHello, an abbreviated handshake's too.
    for (versions, sentinel) in [(super::tls12::BOTH, true), (TLS12, false)] {
        for tickets in [true, false] {
            let (pair, _) = resumable12(SUITE, tickets, |s| s.protocol_versions(versions));
            let (_, mut server, hello) = resuming_hello(&pair, 230);
            server.receive(&hello, NOW).expect("resumes");
            assert!(server.is_resumed(), "{versions:?} {tickets}");
            let flight = server.take_output();
            let tail = &flight[5 + 4 + 2 + 24..5 + 4 + 2 + 32];
            assert_eq!(tail == b"DOWNGRD\x01", sentinel, "{versions:?} {tickets}");
        }
    }
}

#[test]
fn a_resumed_session_keeps_the_client_certificate_it_was_made_with() {
    let (certified, verifier) = super::identity(super::p256_key(240), 2);
    let store = Arc::new(MemorySessionStore::new(4));
    let client_store = Arc::clone(&store);
    let pair = pair_with(
        key_for(SUITE),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[SUITE])
                .server_name("localhost")
                .session_store(client_store)
                .client_certificate(certified)
        },
        |s| {
            s.protocol_versions(TLS12)
                .ticket_key(TicketKey::new([3; 16], &[4; 32]))
                .client_auth(ClientAuth::Required(verifier))
        },
    );
    let (_, server) = handshake(&pair, 241);
    let chain = server.peer_certificates().to_vec();
    assert_eq!(chain.len(), 1);
    let (client, server) = handshake(&pair, 242);
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(
        server
            .peer_certificates()
            .iter()
            .map(|c| c.to_der().to_vec())
            .collect::<Vec<_>>(),
        chain
            .iter()
            .map(|c| c.to_der().to_vec())
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_client_without_the_extended_master_secret_offers_none_of_a_shared_store() {
    // One store, two configurations: the session the one with the
    // extended master secret made is not offered by the one without it,
    // whose resumption the server would refuse (RFC 7627 §5.3).
    for tickets in [true, false] {
        let (pair, store) = resumable12(SUITE, tickets, |s| s);
        handshake(&pair, 250);
        assert_eq!(store.len(), 1);
        let client_store = Arc::clone(&store);
        let plain = pair_with(
            key_for(SUITE),
            |c| {
                c.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[SUITE])
                    .server_name("localhost")
                    .session_store(client_store)
                    .tls12_session_tickets(tickets)
                    .extended_master_secret(false)
            },
            |s| {
                s.protocol_versions(TLS12)
                    .ticket_key(TicketKey::new([3; 16], &[4; 32]))
            },
        );
        let (client, server) = handshake(&plain, 251);
        assert!(!client.is_resumed() && !server.is_resumed(), "{tickets}");
    }
}

#[test]
fn a_client_with_tickets_off_offers_no_ticket_session() {
    // A store shared with a configuration that takes tickets holds a
    // ticket session; one with tickets off neither sends it nor gives it
    // the session ID a ticket goes with.
    let (pair, store) = resumable12(SUITE, true, |s| s);
    handshake(&pair, 260);
    let held = store.take_tls12(Some("localhost")).expect("a session");
    assert!(held.ticket.is_some());
    store.put_tls12(Some("localhost"), held);
    let off = sharing(&store, "localhost", SUITE, false, |s| s);
    let (mut client, _, _) = connect(off, 261);
    let hello = client.take_output();
    let message = records(&hello).swap_remove(0).1;
    let parsed = crate::message::ClientHello::decode(&message[4..]).expect("a hello");
    assert!(parsed.session_id.is_empty(), "no session ID for a ticket");
    let mut has_ticket = true;
    rewrite_client_hello(&hello, |extensions| {
        has_ticket = extensions.iter().any(|(code, _)| *code == SESSION_TICKET);
    });
    assert!(!has_ticket, "no session_ticket with tickets off");
}

#[test]
fn a_session_written_as_a_session_file_and_read_back_resumes() {
    for tickets in [true, false] {
        let (pair, store) = resumable12(SUITE, tickets, |s| s);
        handshake(&pair, 900);
        let session = store.take_tls12(Some("localhost")).expect("a session");
        assert_eq!(session.ticket.is_some(), tickets);
        let der = session.to_der().expect("DER");
        let read = crate::Tls12Session::from_pem(session.to_pem().expect("PEM").as_bytes())
            .expect("reads");
        assert_eq!(*read.to_der().expect("DER"), *der, "tickets {tickets}");
        assert_eq!(
            read.state.master.as_bytes(),
            session.state.master.as_bytes()
        );
        assert_eq!(
            (read.id.clone(), read.ticket.clone()),
            (session.id.clone(), session.ticket.clone())
        );
        assert_eq!(
            (read.suite(), read.lifetime(), read.received()),
            (session.suite(), session.lifetime(), session.received())
        );
        assert_eq!(read.state.server_name.as_deref(), Some("localhost"));
        assert_eq!(
            crate::Ticket::from_der(&der).err(),
            Some(Error::InvalidSession)
        );
        store.put_tls12(Some("localhost"), read);
        let (client, server) = handshake(&pair, 901);
        assert!(
            client.is_resumed() && server.is_resumed(),
            "tickets {tickets}"
        );
    }
}

#[test]
fn without_ephemeral_resumption_no_session_of_an_ephemeral_exchange_is_kept() {
    for (suite, ephemeral) in [
        (Tls12CipherSuite::EcdheEcdsaAes128GcmSha256, true),
        (Tls12CipherSuite::EcdhePskChaCha20Poly1305, true),
        (Tls12CipherSuite::RsaAes128CbcSha, false),
        (Tls12CipherSuite::PskAes128Ccm8, false),
    ] {
        for tickets in [true, false] {
            let (pair, store) = resumable12(suite, tickets, |s| s.resume_ephemeral(false));
            let _ = handshake(&pair, 10);
            let (client, server) = handshake(&pair, 20);
            assert_eq!(
                client.is_resumed() || server.is_resumed(),
                !ephemeral,
                "{suite:?} {tickets}"
            );
            assert_eq!(store.len(), usize::from(!ephemeral), "{suite:?} {tickets}");
        }
    }
}

#[test]
fn stateful_tickets_turn_tls12_tickets_off_and_resume_by_session_id() {
    // As `s_server -no_ticket` does: the client asks for a ticket, gets a
    // session ID, prefixed as configured, and resumes with it.
    let (pair, store) = resumable12(SUITE, true, |s| {
        s.stateful_tickets(true).session_id_prefix(b"abc")
    });
    handshake(&pair, 900);
    let session = store.take_tls12(Some("localhost")).expect("a session");
    assert!(session.ticket.is_none(), "no ticket");
    assert_eq!(session.id.len(), 32);
    assert_eq!(&session.id[..3], b"abc");
    store.put_tls12(Some("localhost"), session);
    let (client, server) = handshake(&pair, 910);
    assert!(client.is_resumed() && server.is_resumed());
}

#[test]
fn a_connection_that_fails_after_its_session_was_kept_drops_it() {
    // As OpenSSL's server drops the session of a connection that ends on
    // a fatal alert: the session ID kept as the handshake ended is gone
    // once a record that fails to open ends the connection, and the next
    // offer of it gets a full handshake.
    let (pair, store) = resumable12(SUITE, false, |s| s);
    let (mut client, mut server) = handshake(&pair, 940);
    let session = store.take_tls12(Some("localhost")).expect("a session");
    let id: [u8; 32] = session.id[..].try_into().expect("32 bytes");
    let cache = pair.server.session_cache().expect("a cache");
    assert!(cache.contains(&id), "kept");
    client.send(b"data").expect("sends");
    let mut data = client.take_output();
    let last = data.len() - 1;
    data[last] ^= 1;
    assert_eq!(server.receive(&data, NOW), Err(Error::BadRecordMac));
    assert!(!cache.contains(&id), "dropped with the connection");
    store.put_tls12(Some("localhost"), session);
    let (client, _) = handshake(&pair, 950);
    assert!(!client.is_resumed());
}

#[test]
fn a_prefix_of_32_bytes_leaves_one_session_id() {
    // The second full handshake draws only the ID the cache holds, and
    // fails with internal_error, as OpenSSL's `-id_prefix` of 32 bytes
    // does.
    let (pair, _) = resumable12(SUITE, false, |s| s.session_id_prefix(&[7; 40]));
    handshake(&pair, 920);
    let (other, _) = resumable12(SUITE, false, |s| s);
    let client = Connection::client(
        Arc::clone(&other.client),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(930)),
        NOW,
    );
    let mut client = client.expect("client starts");
    let mut server = Connection::server(
        Arc::clone(&pair.server),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(931)),
    );
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::SessionIdUnavailable)
    );
    assert_eq!(
        Error::SessionIdUnavailable.alert(),
        AlertDescription::InternalError
    );
}

#[test]
fn a_session_id_never_opens_a_tls_1_3_session_nor_the_reverse() {
    let cache = MemorySessionCache::new(4);
    let session = Session12 {
        suite: SUITE,
        master: MasterSecret::from_slice(SUITE, &[1; 48]).expect("48 bytes"),
        issued: NOW,
        lifetime: 100,
        server_name: None,
        psk_identity: None,
        peer_chain: Vec::new().into(),
    };
    cache.put([9; 32], Cached::Tls12(session));
    assert!(matches!(cache.get(&[9; 32], NOW), Some(Cached::Tls12(_))));
    let (pair, _) = resumable12(SUITE, false, |s| s.stateful_tickets(true));
    let server_cache = pair.server.session_cache().expect("a cache");
    let Some(Cached::Tls12(session)) = cache.get(&[9; 32], NOW) else {
        panic!("kept");
    };
    server_cache.put([9; 32], Cached::Tls12(session));
    assert!(
        crate::server::ticket_session(&pair.server, &[9; 32], NOW).is_none(),
        "a TLS 1.2 session ID offered as a TLS 1.3 ticket"
    );
    // Nor does it push the TLS 1.2 session out of the cache of a server
    // that takes stateful tickets once.
    let (pair, _) = resumable12(SUITE, false, |s| {
        s.stateful_tickets(true).max_early_data(1024)
    });
    let server_cache = pair.server.session_cache().expect("a cache");
    let Some(Cached::Tls12(session)) = cache.get(&[9; 32], NOW) else {
        panic!("kept");
    };
    server_cache.put([9; 32], Cached::Tls12(session));
    assert!(crate::server::ticket_session(&pair.server, &[9; 32], NOW).is_none());
    assert!(server_cache.contains(&[9; 32]), "still kept");
}
