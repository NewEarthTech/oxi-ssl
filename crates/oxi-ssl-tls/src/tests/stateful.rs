//! Stateful TLS 1.3 tickets, as OpenSSL's server issues them under
//! `SSL_OP_NO_TICKET` (SSL_CTX_set_options(3)): each ticket is a 32-byte ID
//! of a session in the server's cache and nothing else, and resumes only
//! while that session is there.

use alloc::sync::Arc;

use super::resumption::{resumable, run, session};
use super::{NOW, pump};
use crate::resumption::Ticket;
use crate::{Error, ServerConfigBuilder, SessionStore, UnixTime};

fn stateful(s: ServerConfigBuilder) -> ServerConfigBuilder {
    s.stateful_tickets(true)
}

/// The tickets in `store`, taken out.
fn tickets(store: &dyn SessionStore) -> alloc::vec::Vec<Ticket> {
    core::iter::from_fn(|| store.take(None)).collect()
}

#[test]
fn a_stateful_ticket_is_a_32_byte_cache_id_that_resumes() {
    let (pair, store) = resumable(|c| c, |s| stateful(s).session_id_prefix(b"abc"));
    run(&pair, 1000);
    let issued = tickets(&*store);
    assert_eq!(issued.len(), 2, "two tickets after a full handshake");
    for ticket in &issued {
        assert_eq!(ticket.identity.len(), 32, "a session ID and nothing else");
        assert_eq!(&ticket.identity[..3], b"abc", "after the prefix");
    }
    assert_ne!(issued[0].identity, issued[1].identity);
    let cache = pair.server.session_cache().expect("a cache");
    for ticket in &issued {
        let id: [u8; 32] = ticket.identity[..].try_into().expect("32 bytes");
        assert!(cache.contains(&id), "kept in the cache");
    }
    for ticket in issued {
        store.put(None, ticket);
    }
    let (client, server) = run(&pair, 1010);
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
}

#[test]
fn another_server_s_stateful_ticket_gives_a_full_handshake() {
    let (pair, store) = resumable(|c| c, stateful);
    run(&pair, 1020);
    let (other, _) = resumable(|c| c, stateful);
    let mut moved = other;
    moved.client = Arc::clone(&pair.client);
    let (client, server) = run(&moved, 1030);
    assert!(!client.is_resumed() && !server.is_resumed());
    assert!(!store.is_empty());
}

#[test]
fn a_ticket_whose_session_left_the_cache_gives_a_full_handshake() {
    // A cache of one session, one ticket each: a second client's session
    // pushes the first client's out.
    let (first, first_store) =
        resumable(|c| c, |s| stateful(s).session_cache_size(1).num_tickets(1));
    run(&first, 1040);
    let (mut second, second_store) = resumable(|c| c, |s| s);
    second.server = Arc::clone(&first.server);
    run(&second, 1050);
    assert_eq!(second_store.len(), 1);
    assert_eq!(first.server.session_cache_overflows(), 1);
    let (client, _) = run(&first, 1060);
    assert!(!client.is_resumed(), "pushed out of the cache");
    assert_eq!(first_store.len(), 1, "a new ticket");
    // A session not found is no timeout, and the new one pushes another out.
    assert_eq!(first.server.session_cache_timeouts(), 0);
    assert_eq!(first.server.session_cache_overflows(), 2);
    // And one past its lifetime, which counts a timeout.
    let (pair, _) = resumable(|c| c, |s| stateful(s).ticket_lifetime(100));
    run(&pair, 1070);
    let (mut client, mut server) = session(&pair, 1080);
    super::pump_at(&mut client, &mut server, UnixTime(NOW.0 + 200)).expect("handshake");
    assert!(!client.is_resumed(), "expired");
    assert_eq!(pair.server.session_cache_timeouts(), 1);
    assert_eq!(pair.server.session_cache_overflows(), 0);
}

#[test]
fn a_stateful_server_without_a_cache_sends_no_ticket() {
    // As OpenSSL's sends none under SSL_OP_NO_TICKET with its cache off.
    let (pair, store) = resumable(|c| c, |s| stateful(s).session_cache_size(0));
    run(&pair, 1090);
    assert_eq!(store.len(), 0);
}

#[test]
fn a_prefix_of_32_bytes_fails_the_second_ticket_and_drops_the_first() {
    // The second ticket's ID is the first's: the connection fails with
    // internal_error and drops the session it kept, so the next connection
    // gets one ticket and fails the same way, as OpenSSL's server does.
    let (pair, store) = resumable(|c| c, |s| stateful(s).session_id_prefix(&[5; 32]));
    for seed in [1100, 1110] {
        let (mut client, mut server) = session(&pair, seed);
        let result = pump(&mut client, &mut server);
        assert_eq!(result, Err(Error::SessionIdUnavailable), "{seed}");
        assert_eq!(server.error(), Some(Error::SessionIdUnavailable));
        let alert = client.receive(&server.take_output(), NOW);
        assert_eq!(
            alert,
            Err(Error::PeerAlert(crate::AlertDescription::InternalError))
        );
        let cache = pair.server.session_cache().expect("a cache");
        assert!(!cache.contains(&[5; 32]), "dropped");
        assert_eq!(tickets(&*store).len(), 1, "{seed}: one ticket");
    }
}

#[test]
fn a_server_that_takes_early_data_resumes_a_stateful_ticket_once() {
    // As OpenSSL's server does with anti-replay on: the second use of a
    // ticket gets a full handshake. Without 0-RTT a ticket resumes again.
    for (max, again) in [(16_384, false), (0, true)] {
        let (pair, store) = resumable(|c| c, |s| stateful(s).max_early_data(max).num_tickets(1));
        run(&pair, 1300);
        let ticket = store.take(None).expect("a ticket");
        let copy = Ticket {
            psk: ticket.psk.duplicate(),
            identity: ticket.identity.clone(),
            alpn: ticket.alpn.clone(),
            server_certificates: ticket.server_certificates.clone(),
            server_name: ticket.server_name.clone(),
            ..ticket
        };
        store.put(None, ticket);
        let (client, _) = run(&pair, 1310);
        assert!(client.is_resumed(), "{max}");
        while store.take(None).is_some() {}
        store.put(None, copy);
        let (client, _) = run(&pair, 1320);
        assert_eq!(client.is_resumed(), again, "{max}");
    }
}
