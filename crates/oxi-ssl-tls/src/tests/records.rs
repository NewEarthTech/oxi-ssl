//! Records and post-handshake messages where the connection allows them or
//! not: application data before the handshake ends, `change_cipher_spec`
//! after it, `close_notify` during it, an alert in the clear after the
//! ServerHello, a NewSessionTicket sent to a server, a KeyUpdate split by
//! application data, and the answer to a KeyUpdate that asks for one.

use alloc::vec::Vec;

use super::refusals::{
    alert, client_refuses, record, records, rewrite_flight, server_handshake_secret, single_group,
};
use super::{NOW, Pair, connect, ml_dsa_key, pair_with, pump};
use crate::{
    AlertDescription, CipherSuite, Connection, ContentType, Error, NamedGroup, Sealer,
    TrafficSecret,
};

const SUITE: CipherSuite = crate::tests::DEFAULT_SUITE;

/// `parts` sealed one record each under `secret`, from sequence number
/// `first` on.
fn sealed(secret: &[u8], first: usize, parts: &[(ContentType, &[u8])]) -> Vec<u8> {
    let keys = TrafficSecret::from_bytes(SUITE, secret)
        .expect("secret")
        .traffic_keys()
        .expect("keys");
    let mut sealer = Sealer::new(keys);
    let mut skipped = Vec::new();
    for _ in 0..first {
        sealer
            .seal(ContentType::Handshake, b"x", 0, &mut skipped)
            .map(drop)
            .expect("seals");
    }
    let mut out = Vec::new();
    for (content_type, content) in parts {
        sealer
            .seal(*content_type, content, 0, &mut out)
            .map(drop)
            .expect("seals");
    }
    out
}

/// A client and a server that have finished their handshake.
fn connected() -> (Connection, Connection, Pair) {
    let (mut client, mut server, pair) = connect(single_group(NamedGroup::X25519), 160);
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected() && server.is_connected());
    (client, server, pair)
}

/// A NewSessionTicket with a one-second lifetime and a two-byte ticket.
const TICKET: [u8; 19] = [4, 0, 0, 15, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 2, 1, 2, 0, 0];

#[test]
fn application_data_before_the_handshake_ends_is_unexpected_message_both_ways() {
    // To the client, after EncryptedExtensions, under the server's
    // handshake key.
    let (mut client, mut server, pair) = connect(single_group(NamedGroup::X25519), 161);
    server.receive(&client.take_output(), NOW).expect("flight");
    let secret = server_handshake_secret(&pair);
    let mut flight = rewrite_flight(&server.take_output(), SUITE, &secret, |messages| {
        messages.truncate(1);
    });
    flight.extend(sealed(
        &secret,
        1,
        &[(ContentType::ApplicationData, b"early")],
    ));
    let error = client.receive(&flight, NOW).expect_err("refused");
    let client_secret = pair.server_log.secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET");
    assert_eq!(
        (
            error,
            alert(&client.take_output(), Some((SUITE, &client_secret)))
        ),
        (
            Error::UnexpectedMessage,
            AlertDescription::UnexpectedMessage
        )
    );

    // To the server, in place of the client's Finished, under the client's
    // handshake key.
    let (mut client, mut server, pair) = connect(single_group(NamedGroup::X25519), 162);
    server.receive(&client.take_output(), NOW).expect("flight");
    client
        .receive(&server.take_output(), NOW)
        .expect("Finished");
    let _ = client.take_output();
    let client_secret = pair.client_log.secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET");
    let early = sealed(
        &client_secret,
        0,
        &[(ContentType::ApplicationData, b"early")],
    );
    let error = server.receive(&early, NOW).expect_err("refused");
    let server_secret = pair.server_log.secret("SERVER_TRAFFIC_SECRET_0");
    assert_eq!(
        (
            error,
            alert(&server.take_output(), Some((SUITE, &server_secret)))
        ),
        (
            Error::UnexpectedMessage,
            AlertDescription::UnexpectedMessage
        )
    );
}

#[test]
fn change_cipher_spec_after_the_handshake_is_refused_both_ways() {
    // Appendix E.4 allows it only before the peer's Finished.
    let change_cipher_spec = record(20, &[1]);
    let (mut client, mut server, _) = connected();
    assert_eq!(
        client.receive(&change_cipher_spec, NOW),
        Err(Error::InvalidChangeCipherSpec)
    );
    assert_eq!(
        server.receive(&change_cipher_spec, NOW),
        Err(Error::InvalidChangeCipherSpec)
    );
}

#[test]
fn a_new_session_ticket_is_for_clients_only() {
    let (mut client, mut server, pair) = connected();
    let to_client = sealed(
        &pair.server_log.secret("SERVER_TRAFFIC_SECRET_0"),
        0,
        &[(ContentType::Handshake, &TICKET)],
    );
    assert_eq!(client.receive(&to_client, NOW), Ok(()));
    let to_server = sealed(
        &pair.client_log.secret("CLIENT_TRAFFIC_SECRET_0"),
        0,
        &[(ContentType::Handshake, &TICKET)],
    );
    assert_eq!(
        server.receive(&to_server, NOW),
        Err(Error::UnexpectedMessage)
    );
}

#[test]
fn a_key_update_that_asks_for_one_is_answered() {
    // §4.7.3: the receiver of update_requested sends a KeyUpdate of its
    // own, which moves the requester's read key: the requester logs the
    // peer's next generation.
    for requested in [false, true] {
        let pair = pair_with(ml_dsa_key(34), |c| c, |s| s);
        let (mut client, mut server, pair) = connect(pair, 163);
        pump(&mut client, &mut server).expect("handshake");
        client.update_keys(requested).expect("updates");
        pump(&mut client, &mut server).expect("delivers");
        let answered = pair
            .client_log
            .sorted()
            .iter()
            .any(|line| line.starts_with("SERVER_TRAFFIC_SECRET_N "));
        assert_eq!(answered, requested, "update_requested {requested}");
    }
}

#[test]
fn close_notify_before_the_handshake_ends_is_the_peer_s_alert() {
    let (mut client, _, _) = connect(single_group(NamedGroup::X25519), 164);
    let _ = client.take_output();
    assert_eq!(
        client.receive(&record(21, &[1, 0]), NOW),
        Err(Error::PeerAlert(AlertDescription::CloseNotify))
    );
    assert!(!client.peer_closed());
}

#[test]
fn application_data_inside_a_handshake_message_is_refused() {
    // §5.1: a handshake message's fragments may not be split by another
    // record type. The same KeyUpdate in one record passes.
    let key_update = [24, 0, 0, 1, 0];
    let (mut client, _, pair) = connected();
    let whole = sealed(
        &pair.server_log.secret("SERVER_TRAFFIC_SECRET_0"),
        0,
        &[(ContentType::Handshake, &key_update)],
    );
    assert_eq!(client.receive(&whole, NOW), Ok(()));
    let (mut client, _, pair) = connected();
    let split = sealed(
        &pair.server_log.secret("SERVER_TRAFFIC_SECRET_0"),
        0,
        &[
            (ContentType::Handshake, &key_update[..3]),
            (ContentType::ApplicationData, b"x"),
            (ContentType::Handshake, &key_update[3..]),
        ],
    );
    assert_eq!(
        client.receive(&split, NOW),
        Err(Error::IncompleteHandshakeMessage)
    );
}

#[test]
fn a_clear_alert_after_the_server_hello_is_unexpected_message() {
    // Both oracles' clients answer an alert in the clear after the
    // ServerHello, of either level, with unexpected_message: once the
    // handshake is encrypted the only record type is application_data
    // (RFC 9846 §5, §5.2).
    for alert in [[2, 40], [1, 0], [1, 90]] {
        let refused = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
            let (content_type, server_hello) = records(flight).remove(0);
            assert_eq!(content_type, 22, "the ServerHello leads the flight");
            [record(22, &server_hello), record(21, &alert)].concat()
        });
        assert_eq!(
            refused,
            (Error::UnexpectedRecord, AlertDescription::UnexpectedMessage),
            "{alert:?}"
        );
    }
}

#[test]
fn a_server_reads_a_clear_alert_after_its_flight() {
    // A client that refuses the server's flight before it has keys of its
    // own sends its alert in the clear, as both oracles' clients do.
    let (mut client, mut server, _) = connect(single_group(NamedGroup::X25519), 165);
    server
        .receive(&client.take_output(), NOW)
        .expect("server answers");
    let _ = server.take_output();
    assert_eq!(
        server.receive(&record(21, &[2, 48]), NOW),
        Err(Error::PeerAlert(AlertDescription::UnknownCa))
    );
}

#[test]
fn the_server_s_extensions_count_as_read_at_encrypted_extensions() {
    // `s_client` says `Can't use SSL_get_servername` once they are, as the
    // oracle's servername callback does: not between the ServerHello and
    // the EncryptedExtensions of TLS 1.3.
    let (mut client, mut server, _) = connect(single_group(NamedGroup::X25519), 166);
    server
        .receive(&client.take_output(), NOW)
        .expect("server answers");
    let flight = server.take_output();
    let mut records = records(&flight).into_iter();
    let (_, server_hello) = records.next().expect("a ServerHello");
    assert!(!client.server_extensions_read());
    client
        .receive(&record(22, &server_hello), NOW)
        .expect("ServerHello");
    assert!(!client.server_extensions_read());
    let rest: Vec<u8> = records
        .flat_map(|(content_type, fragment)| record(content_type, &fragment))
        .collect();
    client.receive(&rest, NOW).expect("the rest of the flight");
    assert!(client.server_extensions_read());
}
