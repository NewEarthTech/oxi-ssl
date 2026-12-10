//! Session tickets and resumption (RFC 9846 §2.2, §4.3.11, §4.7.1): the
//! tickets a server sends, the ClientHello that offers one, and every
//! check on the way, each shown to refuse or to fall back as the RFC
//! says.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::refusals::{alert, find, records, rewrite_client_hello, rewrite_server_hello};
use super::{NOW, Pair, identity, ml_dsa_key, pair_with, pump, pump_at};
use crate::extension::{PRE_SHARED_KEY, PSK_KEY_EXCHANGE_MODES};
use crate::test_support::TestRng;
use crate::{
    AlertDescription, CipherSuite, ClientAuth, ClientConfigBuilder, Connection, Error,
    MemorySessionStore, NamedGroup, ServerConfigBuilder, SessionStore, TicketKey, UnixTime,
};

pub(crate) fn ticket_key(seed: u8) -> TicketKey {
    TicketKey::new([seed; 16], &[seed.wrapping_add(1); 32])
}

/// A pair whose client keeps tickets in a store, and whose server seals
/// them under a fixed key.
pub(crate) fn resumable(
    client: impl FnOnce(ClientConfigBuilder) -> ClientConfigBuilder,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> (Pair, Arc<MemorySessionStore>) {
    let store = Arc::new(MemorySessionStore::new(16));
    let client_store = Arc::clone(&store);
    let pair = pair_with(
        ml_dsa_key(40),
        move |c| client(c.session_store(client_store)),
        move |s| server(s.ticket_key(ticket_key(7))),
    );
    (pair, store)
}

/// One connection of `pair`'s client to its server, with the client's
/// clock at `client_now`.
pub(crate) fn session_at(pair: &Pair, seed: u64, client_now: UnixTime) -> (Connection, Connection) {
    let client = Connection::client(
        Arc::clone(&pair.client),
        Box::new(TestRng::new(seed)),
        client_now,
    )
    .expect("client starts");
    let server = Connection::server(Arc::clone(&pair.server), Box::new(TestRng::new(seed + 1)));
    (client, server)
}

pub(crate) fn session(pair: &Pair, seed: u64) -> (Connection, Connection) {
    session_at(pair, seed, NOW)
}

/// Runs one whole session of `pair`.
pub(crate) fn run(pair: &Pair, seed: u64) -> (Connection, Connection) {
    let (mut client, mut server) = session(pair, seed);
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected(), "client: {:?}", client.error());
    assert!(server.is_connected(), "server: {:?}", server.error());
    (client, server)
}

#[test]
fn a_session_resumes_with_a_ticket_and_matching_key_logs() {
    let (pair, store) = resumable(|c| c, |s| s);
    let (first, _) = run(&pair, 100);
    assert!(!first.is_resumed());
    assert_eq!(
        store.len(),
        2,
        "OpenSSL's two tickets after a full handshake"
    );
    let (client, server) = run(&pair, 110);
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(client.group(), Some(NamedGroup::X25519MlKem768));
    assert_eq!(client.peer_signature_scheme(), None, "no CertificateVerify");
    assert_eq!(
        client.peer_certificates().len(),
        1,
        "the original session's"
    );
    assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
    assert_eq!(
        store.len(),
        2,
        "one ticket used, one sent after a resumption"
    );
}

#[test]
fn every_suite_and_post_quantum_group_resumes() {
    for &suite in CipherSuite::ALL {
        for group in [
            NamedGroup::X25519MlKem768,
            NamedGroup::SecP256r1MlKem768,
            NamedGroup::SecP384r1MlKem1024,
            NamedGroup::MlKem768,
            NamedGroup::X25519,
        ] {
            let (pair, _) = resumable(
                |c| {
                    c.cipher_suites(&[suite])
                        .groups(&[group])
                        .key_shares(&[group])
                },
                |s| s.groups(&[group]).cipher_suites(CipherSuite::ALL),
            );
            run(&pair, 120);
            let (client, server) = run(&pair, 130);
            assert!(
                client.is_resumed() && server.is_resumed(),
                "{suite:?} {group}"
            );
            assert_eq!(server.group(), Some(group), "{suite:?} {group}");
            assert_eq!(server.cipher_suite(), Some(suite));
            assert_eq!(
                pair.client_log.sorted(),
                pair.server_log.sorted(),
                "{suite:?} {group}"
            );
        }
    }
}

#[test]
fn a_hybrid_session_does_not_resume_with_a_classical_group() {
    // The server that issued the ticket ran X25519MLKEM768; one that takes
    // only x25519 passes over the ticket and runs a full handshake.
    let (pair, store) = resumable(
        |c| {
            c.groups(&[NamedGroup::X25519MlKem768, NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519MlKem768, NamedGroup::X25519])
        },
        |s| s,
    );
    run(&pair, 140);
    let classical = pair_with(
        ml_dsa_key(40),
        |c| c,
        |s| s.ticket_key(ticket_key(7)).groups(&[NamedGroup::X25519]),
    );
    let pair = Pair {
        server: Arc::clone(&classical.server),
        ..pair
    };
    let (client, server) = run(&pair, 150);
    assert!(!client.is_resumed() && !server.is_resumed());
    assert_eq!(server.group(), Some(NamedGroup::X25519));
    assert!(!store.is_empty());
}

#[test]
fn a_client_refuses_a_hybrid_ticket_resumed_with_a_classical_share() {
    let (pair, _) = resumable(
        |c| {
            c.groups(&[NamedGroup::X25519MlKem768, NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519MlKem768, NamedGroup::X25519])
        },
        |s| s,
    );
    run(&pair, 160);
    let (mut client, mut server) = session(&pair, 170);
    server.receive(&client.take_output(), NOW).expect("resumes");
    let flight = rewrite_server_hello(&server.take_output(), |hello| {
        let at = find(&hello.extensions, crate::extension::KEY_SHARE);
        let mut share = alloc::vec![0, 29, 0, 32];
        share.extend([9u8; 32]);
        hello.extensions[at].1 = share;
    });
    assert_eq!(client.receive(&flight, NOW), Err(Error::IllegalParameter));
    assert_eq!(
        alert(&client.take_output(), None),
        AlertDescription::IllegalParameter
    );
}

/// The first ClientHello of `client`, offering `modes` alone in
/// psk_key_exchange_modes and the next ticket of `store`, with its binder.
fn hello_with_modes(client: &mut Connection, store: &MemorySessionStore, modes: &[u8]) -> Vec<u8> {
    let ticket = store.take(None).expect("a ticket");
    let record = rewrite_client_hello(&client.take_output(), |extensions| {
        let at = find(extensions, PSK_KEY_EXCHANGE_MODES);
        let mut data = alloc::vec![modes.len() as u8];
        data.extend_from_slice(modes);
        extensions[at].1 = data;
        let mut w = crate::codec::Writer::new();
        w.vec16(|w| {
            w.vec16(|w| w.bytes(&ticket.identity));
            w.u32(ticket.obfuscated_age(NOW));
        });
        w.vec16(|w| w.vec8(|w| w.bytes(&alloc::vec![0; ticket.suite.hash_len()])));
        let at = find(extensions, PRE_SHARED_KEY);
        extensions[at].1 = w.finish().expect("fits");
    });
    let mut message = record[5..].to_vec();
    crate::client::fill_ticket_binder(&mut message, ticket).expect("binder");
    super::refusals::record(22, &message)
}

#[test]
fn psk_ke_resumes_without_a_key_exchange_only_when_the_server_allows_it() {
    for server_allows in [true, false] {
        let (pair, store) = resumable(|c| c.psk_ke(true), |s| s.psk_ke(server_allows));
        run(&pair, 180);
        // The client offers psk_dhe_ke first, which the server prefers.
        let (client, _) = run(&pair, 190);
        assert!(client.is_resumed() && client.group().is_some());
        // A ClientHello offering psk_ke alone resumes with no key share,
        // or not at all.
        let (mut client, mut server) = session(&pair, 200);
        let hello = hello_with_modes(&mut client, &store, &[0]);
        server.receive(&hello, NOW).expect("answers");
        assert_eq!(server.is_resumed(), server_allows);
        assert_eq!(server.group().is_none(), server_allows);
        let reply = records(&server.take_output());
        let server_hello =
            crate::message::ServerHello::decode(&reply[0].1[4..]).expect("a ServerHello");
        let extensions = server_hello.extensions.expect("extensions");
        assert_eq!(
            extensions.contains(crate::extension::KEY_SHARE),
            !server_allows
        );
        assert_eq!(extensions.contains(PRE_SHARED_KEY), server_allows);
    }
}

#[test]
fn a_flipped_binder_is_decrypt_error() {
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 230);
    let (mut client, mut server) = session(&pair, 240);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        let at = find(extensions, PRE_SHARED_KEY);
        let data = &mut extensions[at].1;
        let last = data.len() - 1;
        data[last] ^= 1;
    });
    assert_eq!(server.receive(&hello, NOW), Err(Error::BadFinished));
    assert_eq!(
        alert(&server.take_output(), None),
        AlertDescription::DecryptError
    );
}

#[test]
fn a_binder_count_unlike_the_identity_count_is_illegal_parameter() {
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 250);
    let (mut client, mut server) = session(&pair, 260);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        let at = find(extensions, PRE_SHARED_KEY);
        let data = &mut extensions[at].1;
        // Append a second binder of 32 bytes to the binders list.
        let binders_at = data.len() - (2 + 1 + crate::tests::DEFAULT_SUITE.hash_len());
        let len = u16::from_be_bytes([data[binders_at], data[binders_at + 1]]) + 33;
        data[binders_at..binders_at + 2].copy_from_slice(&len.to_be_bytes());
        data.push(32);
        data.extend([0u8; 32]);
    });
    assert_eq!(server.receive(&hello, NOW), Err(Error::IllegalParameter));
}

#[test]
fn a_ticket_past_its_lifetime_brings_a_full_handshake() {
    let (pair, _) = resumable(|c| c, |s| s.ticket_lifetime(60));
    run(&pair, 270);
    // The client's clock still finds the ticket valid; the server's does
    // not.
    let (mut client, mut server) = session(&pair, 280);
    let later = UnixTime(NOW.0 + 61);
    server
        .receive(&client.take_output(), later)
        .expect("answers");
    pump_at(&mut client, &mut server, later).expect("handshake");
    assert!(client.is_connected() && !client.is_resumed() && !server.is_resumed());
}

#[test]
fn a_client_drops_a_ticket_past_its_lifetime() {
    let (pair, store) = resumable(|c| c, |s| s.ticket_lifetime(60));
    run(&pair, 290);
    let (mut client, mut server) = session_at(&pair, 300, UnixTime(NOW.0 + 61));
    pump(&mut client, &mut server).expect("handshake");
    assert!(!client.is_resumed());
    assert_eq!(store.len(), 2, "both expired tickets dropped, two new ones");
}

#[test]
fn a_ticket_of_another_hash_is_passed_over() {
    // The ticket comes from a session of the default suite; a server that
    // now chooses a suite of another hash cannot use it (§4.3.11).
    let other = super::of_another_hash(crate::tests::DEFAULT_SUITE);
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 310);
    let sha256 = pair_with(
        ml_dsa_key(40),
        |c| c,
        |s| s.ticket_key(ticket_key(7)).cipher_suites(&[other]),
    );
    let pair = Pair {
        server: Arc::clone(&sha256.server),
        ..pair
    };
    let (client, server) = run(&pair, 320);
    assert!(!client.is_resumed() && !server.is_resumed());
}

#[test]
fn a_ticket_the_server_cannot_open_is_passed_over() {
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 330);
    let other = pair_with(ml_dsa_key(40), |c| c, |s| s.ticket_key(ticket_key(9)));
    let pair = Pair {
        server: Arc::clone(&other.server),
        ..pair
    };
    let (client, server) = run(&pair, 340);
    assert!(!client.is_resumed() && !server.is_resumed());
}

#[test]
fn a_rotated_key_still_opens_the_tickets_of_the_key_before() {
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 350);
    let rotated = Arc::new(pair.server.rotate_ticket_key(ticket_key(11)));
    let pair = Pair {
        server: Arc::clone(&rotated),
        ..pair
    };
    let (client, _) = run(&pair, 360);
    assert!(client.is_resumed(), "sealed under the key before");
    let twice = Arc::new(rotated.rotate_ticket_key(ticket_key(13)));
    let older = Pair {
        server: twice,
        ..pair
    };
    // The ticket the last session got is sealed under key 11, which still
    // opens; one sealed under key 7 would not.
    let (client, _) = run(&older, 370);
    assert!(client.is_resumed());
}

#[test]
fn a_server_sends_the_configured_number_of_tickets() {
    for (count, expected) in [(0usize, 0usize), (1, 1), (4, 4)] {
        let (pair, store) = resumable(|c| c, |s| s.num_tickets(count));
        run(&pair, 380);
        assert_eq!(store.len(), expected, "{count}");
    }
    // A client without psk_key_exchange_modes gets none (§4.3.9).
    let pair = pair_with(ml_dsa_key(41), |c| c, |s| s.ticket_key(ticket_key(7)));
    let (mut client, mut server, _) = super::connect(pair, 390);
    pump(&mut client, &mut server).expect("handshake");
    let tickets = records(&server.take_output());
    assert!(tickets.is_empty());
}

#[test]
fn a_resumed_session_keeps_the_client_certificate_the_server_required() {
    let (client_certified, client_verifier) = identity(ml_dsa_key(42), 3);
    let (pair, _) = resumable(
        |c| c.client_certificate(client_certified),
        |s| s.client_auth(ClientAuth::Required(client_verifier)),
    );
    run(&pair, 400);
    let (client, server) = run(&pair, 410);
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(server.peer_certificates().len(), 1);
}

#[test]
fn a_ticket_without_a_client_certificate_does_not_resume_where_one_is_required() {
    let (client_certified, client_verifier) = identity(ml_dsa_key(43), 4);
    let (pair, _) = resumable(|c| c.client_certificate(client_certified), |s| s);
    run(&pair, 420);
    let strict = pair_with(
        ml_dsa_key(40),
        |c| c,
        |s| {
            s.ticket_key(ticket_key(7))
                .client_auth(ClientAuth::Required(client_verifier))
        },
    );
    let pair = Pair {
        server: Arc::clone(&strict.server),
        ..pair
    };
    let (client, server) = run(&pair, 430);
    assert!(!client.is_resumed());
    assert_eq!(server.peer_certificates().len(), 1, "a full client auth");
}

#[test]
fn a_server_hello_selecting_a_second_identity_or_another_hash_is_illegal_parameter() {
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 440);
    for change in 0..2 {
        let (mut client, mut server) = session(&pair, 450 + change);
        server.receive(&client.take_output(), NOW).expect("resumes");
        let flight = rewrite_server_hello(&server.take_output(), |hello| {
            if change == 0 {
                let at = find(&hello.extensions, PRE_SHARED_KEY);
                hello.extensions[at].1 = alloc::vec![0, 1];
            } else {
                hello.suite = super::of_another_hash(crate::tests::DEFAULT_SUITE).code();
            }
        });
        assert_eq!(
            client.receive(&flight, NOW),
            Err(Error::IllegalParameter),
            "{change}"
        );
    }
}

#[test]
fn a_ticket_with_a_changed_byte_is_passed_over() {
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 480);
    let (mut client, mut server) = session(&pair, 490);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        // The identity's 40th byte, inside the sealed state.
        let at = find(extensions, PRE_SHARED_KEY);
        extensions[at].1[4 + 40] ^= 1;
    });
    server.receive(&hello, NOW).expect("a full handshake");
    assert!(!server.is_resumed());
}

/// A NewSessionTicket sealed under the server's application key of a
/// connected `pair`, as the record after the server's own tickets.
fn ticket_record(pair: &Pair, after: usize, lifetime: u32) -> Vec<u8> {
    let message = crate::message::NewSessionTicket {
        lifetime,
        age_add: 1,
        nonce: &[9],
        ticket: &[1, 2, 3],
        max_early_data: None,
    }
    .encode()
    .expect("encodes");
    let secret = pair.server_log.secret("SERVER_TRAFFIC_SECRET_0");
    let mut sealer = crate::Sealer::new(
        crate::TrafficSecret::from_bytes(crate::tests::DEFAULT_SUITE, &secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    let mut out = Vec::new();
    for _ in 0..after {
        let _ = sealer.seal(crate::ContentType::Handshake, b"x", 0, &mut Vec::new());
    }
    let _ = sealer
        .seal(crate::ContentType::Handshake, &message, 0, &mut out)
        .expect("seals");
    out
}

#[test]
fn a_client_drops_a_ticket_of_lifetime_0_and_caps_one_at_seven_days() {
    let (pair, store) = resumable(|c| c, |s| s.num_tickets(0));
    let (mut client, _) = run(&pair, 500);
    assert!(store.is_empty());
    client
        .receive(&ticket_record(&pair, 0, 0), NOW)
        .expect("takes it");
    assert!(store.is_empty(), "lifetime 0: discard (§4.7.1)");
    client
        .receive(&ticket_record(&pair, 1, u32::MAX), NOW)
        .expect("takes it");
    let ticket = store.take(None).expect("kept");
    assert_eq!(ticket.lifetime(), 604_800);
    assert!(!ticket.is_valid_at(UnixTime(NOW.0 + 604_801)));
}

#[test]
fn a_ticket_issued_in_the_server_s_future_brings_a_full_handshake() {
    // The server's clock went back 100 seconds since it sealed the ticket,
    // beyond the 10 s tolerance; 9 seconds back is within it.
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 520);
    for (back, resumed) in [(100u64, false), (9, true)] {
        let (mut client, mut server) = session(&pair, 530 + back);
        let earlier = UnixTime(NOW.0 - back);
        server
            .receive(&client.take_output(), earlier)
            .expect("answers");
        pump_at(&mut client, &mut server, earlier).expect("handshake");
        assert_eq!(server.is_resumed(), resumed, "{back} s");
    }
}

/// A copy of `ticket`, for tests that offer it twice.
pub(crate) fn clone_ticket(ticket: &crate::Ticket) -> crate::Ticket {
    crate::Ticket {
        suite: ticket.suite,
        psk: crate::ResumptionPsk::from_bytes(ticket.suite, ticket.psk.as_bytes()).expect("psk"),
        identity: ticket.identity.clone(),
        age_add: ticket.age_add,
        lifetime: ticket.lifetime,
        received: ticket.received,
        max_early_data: ticket.max_early_data,
        group: ticket.group,
        alpn: ticket.alpn.clone(),
        record_size_limit: ticket.record_size_limit,
        server_certificates: ticket.server_certificates.clone(),
        server_name: ticket.server_name.clone(),
    }
}

#[test]
fn a_resumed_server_hello_without_a_key_share_is_illegal_parameter_without_psk_ke() {
    let (pair, _) = resumable(|c| c, |s| s);
    run(&pair, 540);
    let (mut client, mut server) = session(&pair, 550);
    server.receive(&client.take_output(), NOW).expect("resumes");
    let flight = rewrite_server_hello(&server.take_output(), |hello| {
        let at = find(&hello.extensions, crate::extension::KEY_SHARE);
        hello.extensions.remove(at);
    });
    assert_eq!(client.receive(&flight, NOW), Err(Error::IllegalParameter));
}

#[test]
fn a_server_tries_the_first_eight_identities_only() {
    // A ClientHello whose usable ticket is its 8th identity resumes; one
    // whose usable ticket is its 9th gets a full handshake, so a hostile
    // ClientHello makes the server open at most 8 tickets
    // (`MAX_IDENTITIES_TRIED`).
    let (pair, store) = resumable(|c| c, |s| s);
    run(&pair, 560);
    let ticket = store.take(None).expect("a ticket");
    for (place, resumed) in [(8usize, true), (9, false)] {
        store.put(None, clone_ticket(&ticket));
        let (mut client, mut server) = session(&pair, 570 + place as u64);
        let age = ticket.obfuscated_age(NOW);
        let decoy = [7u8; 64];
        let mut identities: Vec<(&[u8], u32)> = alloc::vec![(&decoy[..], age); place - 1];
        identities.push((&ticket.identity, age));
        let hash_len = ticket.suite.hash_len();
        let binders_len = 2 + identities.len() * (1 + hash_len);
        let record = rewrite_client_hello(&client.take_output(), |extensions| {
            let at = find(extensions, PRE_SHARED_KEY);
            let mut w = crate::codec::Writer::new();
            w.vec16(|w| {
                for (identity, age) in &identities {
                    w.vec16(|w| w.bytes(identity));
                    w.u32(*age);
                }
            });
            w.vec16(|w| {
                for _ in &identities {
                    w.vec8(|w| w.bytes(&alloc::vec![0; hash_len]));
                }
            });
            extensions[at].1 = w.finish().expect("fits");
        });
        let mut message = record[5..].to_vec();
        let cut = message.len() - binders_len;
        let mut transcript = crate::Transcript::new();
        transcript.select(ticket.suite).expect("suite");
        let binder = crate::EarlySecret::new(ticket.suite, Some(ticket.psk.as_bytes()))
            .binder_key(crate::PskKind::Resumption)
            .expect("binder key")
            .finished_key()
            .expect("finished key")
            .verify_data(&transcript.hash_with(&message[..cut]).expect("hash"))
            .expect("binder");
        let at = message.len() - hash_len;
        message[at..].copy_from_slice(binder.as_bytes());
        server
            .receive(&super::refusals::record(22, &message), NOW)
            .expect("answers");
        assert_eq!(server.is_resumed(), resumed, "the ticket at place {place}");
    }
}

#[test]
fn a_ticket_written_as_a_session_file_and_read_back_resumes_with_0_rtt() {
    let (pair, store) = resumable(
        |c| c.early_data(true).alpn_protocols(&[b"h2"]),
        |s| s.max_early_data(16_384).alpn_protocols(&[b"h2"]),
    );
    run(&pair, 800);
    let ticket = store.take(None).expect("a ticket");
    while store.take(None).is_some() {}
    let der = ticket.to_der().expect("DER");
    let pem = ticket.to_pem().expect("PEM");
    assert!(pem.starts_with("-----BEGIN SSL SESSION PARAMETERS-----\n"));
    let read = crate::Ticket::from_pem(pem.as_bytes()).expect("reads");
    assert_eq!(*read.to_der().expect("DER"), *der);
    assert_eq!(read.psk.as_bytes(), ticket.psk.as_bytes());
    assert_eq!(read.identity, ticket.identity);
    assert_eq!(
        (read.suite(), read.lifetime(), read.received(), read.age_add),
        (
            ticket.suite(),
            ticket.lifetime(),
            ticket.received(),
            ticket.age_add
        )
    );
    assert_eq!(read.max_early_data(), 16_384);
    assert_eq!(
        (read.group, read.alpn.as_deref()),
        (ticket.group, Some(&b"h2"[..]))
    );
    assert_eq!(
        read.server_certificates()[0].to_der(),
        ticket.server_certificates()[0].to_der()
    );
    assert!(matches!(
        crate::SavedSession::from_der(&der),
        Ok(crate::SavedSession::Tls13(_))
    ));
    assert_eq!(
        crate::Tls12Session::from_der(&der).err(),
        Some(Error::InvalidSession)
    );

    store.put(None, read);
    let (mut client, mut server) = session(&pair, 801);
    assert_eq!(client.send_early_data(b"early"), Ok(5));
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(server.early_data(), crate::EarlyData::Accepted);
}

#[test]
fn a_client_offers_the_tickets_suite_first_and_the_others_of_its_hash_next() {
    // A ticket of AES-256-GCM from a server that takes only that suite;
    // the client's own order is ChaCha20-Poly1305, AES-256-GCM, AES-128-GCM.
    let (pair, store) = resumable(|c| c, |s| s.cipher_suites(&[CipherSuite::Aes256GcmSha384]));
    run(&pair, 810);
    let suites = |pair: &Pair, seed: u64| -> Vec<u16> {
        let (mut client, _) = session(pair, seed);
        let hello = client.take_output();
        crate::message::ClientHello::decode(&records(&hello)[0].1[4..])
            .expect("a ClientHello")
            .cipher_suites
            .iter()
            .filter(|code| *code >> 8 == 0x13)
            .collect()
    };
    let code = |suite: CipherSuite| suite.code();
    assert_eq!(
        suites(&pair, 811),
        [
            code(CipherSuite::Aes256GcmSha384),
            code(CipherSuite::ChaCha20Poly1305Sha256),
            code(CipherSuite::Aes128GcmSha256),
        ]
    );
    // A ticket of AES-128-GCM: ChaCha20-Poly1305 shares its hash.
    while store.take(None).is_some() {}
    let (pair, store) = resumable(|c| c, |s| s.cipher_suites(&[CipherSuite::Aes128GcmSha256]));
    run(&pair, 812);
    assert_eq!(
        suites(&pair, 813),
        [
            code(CipherSuite::Aes128GcmSha256),
            code(CipherSuite::ChaCha20Poly1305Sha256),
            code(CipherSuite::Aes256GcmSha384),
        ]
    );
    // Without a ticket, the configured order.
    while store.take(None).is_some() {}
    assert_eq!(
        suites(&pair, 814),
        [
            code(CipherSuite::ChaCha20Poly1305Sha256),
            code(CipherSuite::Aes256GcmSha384),
            code(CipherSuite::Aes128GcmSha256),
        ]
    );
}
