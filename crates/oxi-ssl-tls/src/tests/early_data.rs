//! 0-RTT data (RFC 9846 §2.3, §4.3.10, §4.6, §8): sent under a ticket
//! that allows it, taken or refused by the server, never taken twice from
//! one ClientHello, and held to the size the ticket and the server set.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::refusals::{record, records};
use super::resumption::{resumable, run, session, session_at, ticket_key};
use super::{NOW, Pair, ml_dsa_key, pair_with, pump};
use crate::{
    ClientConfigBuilder, ContentType, EarlyData, Error, NamedGroup, Sealer, ServerConfigBuilder,
    TrafficSecret, UnixTime,
};

/// A pair whose client offers 0-RTT data and whose server takes up to
/// `max` bytes of it, after one full handshake has filled the store.
fn early_pair(
    max: u32,
    client: impl FnOnce(ClientConfigBuilder) -> ClientConfigBuilder,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> Pair {
    let (pair, _) = resumable(
        |c| client(c.early_data(true)),
        |s| server(s.max_early_data(max)),
    );
    run(&pair, 500);
    pair
}

/// `pair` with its server replaced by one sealing tickets under the same
/// key, set up by `server`.
fn with_server(
    pair: Pair,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> Pair {
    let other = pair_with(
        ml_dsa_key(40),
        |c| c,
        |s| server(s.ticket_key(ticket_key(7))),
    );
    Pair {
        server: Arc::clone(&other.server),
        ..pair
    }
}

#[test]
fn zero_rtt_data_is_taken_read_apart_and_keyed_as_both_sides_log() {
    let pair = early_pair(16_384, |c| c, |s| s);
    let (mut client, mut server) = session(&pair, 510);
    assert_eq!(client.early_data(), EarlyData::Offered);
    assert_eq!(client.send_early_data(b"early bytes"), Ok(11));
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected() && server.is_connected());
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(client.early_data(), EarlyData::Accepted);
    assert_eq!(server.early_data(), EarlyData::Accepted);
    let mut buf = [0u8; 64];
    let read = server.read_early_data(&mut buf);
    assert_eq!(&buf[..read], b"early bytes");
    assert_eq!(server.read(&mut buf), 0, "0-RTT data waits apart");
    assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
    let lines = pair.server_log.sorted();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("CLIENT_EARLY_TRAFFIC_SECRET "))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("EARLY_EXPORTER_SECRET "))
    );
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    client
        .export_early_keying_material(b"label", b"ctx", &mut a)
        .expect("early exporter");
    server
        .export_early_keying_material(b"label", b"ctx", &mut b)
        .expect("early exporter");
    assert_eq!(a, b);
    let mut c = [0u8; 32];
    client
        .export_keying_material(b"label", b"ctx", &mut c)
        .expect("exporter");
    assert_ne!(a, c, "the early exporter is not the main one");
    client.send(b"one rtt").expect("sends");
    pump(&mut client, &mut server).expect("delivers");
    let read = server.read(&mut buf);
    assert_eq!(&buf[..read], b"one rtt");
}

#[test]
fn zero_rtt_data_streams_in_records_up_to_the_ticket_s_limit() {
    let pair = early_pair(40_000, |c| c, |s| s);
    let (mut client, mut server) = session(&pair, 520);
    let data: Vec<u8> = (0..50_000u32).map(|i| i as u8).collect();
    assert_eq!(client.send_early_data(&data), Ok(40_000));
    assert_eq!(client.send_early_data(b"more"), Ok(0));
    assert_eq!(client.early_data_sent(), 40_000);
    pump(&mut client, &mut server).expect("handshake");
    let mut buf = alloc::vec![0u8; 50_000];
    assert_eq!(server.read_early_data(&mut buf), 40_000);
    assert_eq!(&buf[..40_000], &data[..40_000]);
}

#[test]
fn a_server_that_takes_none_refuses_zero_rtt_and_still_resumes() {
    let pair = with_server(early_pair(16_384, |c| c, |s| s), |s| s);
    let (mut client, mut server) = session(&pair, 530);
    assert_eq!(client.send_early_data(b"lost"), Ok(4));
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_resumed() && server.is_resumed());
    assert_eq!(client.early_data(), EarlyData::Rejected);
    assert_eq!(server.early_data(), EarlyData::Rejected);
    assert_eq!(client.early_data_sent(), 4, "not delivered");
    let mut buf = [0u8; 8];
    assert_eq!(server.read_early_data(&mut buf), 0);
    assert_eq!(
        server.export_early_keying_material(b"l", b"", &mut buf),
        Err(Error::EarlyDataUnavailable)
    );
}

#[test]
fn a_replayed_client_hello_resumes_but_its_zero_rtt_data_is_refused() {
    let pair = early_pair(16_384, |c| c, |s| s);
    let (mut client, mut first) = session(&pair, 540);
    client.send_early_data(b"pay once").expect("sends");
    let flight = client.take_output();
    first.receive(&flight, NOW).expect("takes it");
    assert_eq!(first.early_data(), EarlyData::Accepted);
    let mut replay = crate::Connection::server(
        Arc::clone(&pair.server),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(9)),
    );
    replay.receive(&flight, NOW).expect("answers");
    assert_eq!(replay.early_data(), EarlyData::Rejected);
    assert!(replay.is_resumed());
    let mut buf = [0u8; 16];
    assert_eq!(replay.read_early_data(&mut buf), 0);
}

#[test]
fn more_zero_rtt_data_than_the_server_takes_is_unexpected_message() {
    // The ticket allows 16,384 bytes; this server takes 100.
    let pair = with_server(early_pair(16_384, |c| c, |s| s), |s| s.max_early_data(100));
    let (mut client, mut server) = session(&pair, 550);
    assert_eq!(client.send_early_data(&[7; 101]), Ok(101));
    assert_eq!(
        server.receive(&client.take_output(), NOW),
        Err(Error::TooMuchEarlyData)
    );
    assert_eq!(
        Error::TooMuchEarlyData.alert(),
        crate::AlertDescription::UnexpectedMessage
    );
}

#[test]
fn refused_zero_rtt_data_past_the_skip_budget_is_bad_record_mac() {
    let pair = with_server(early_pair(40_000, |c| c, |s| s), |s| s);
    let (mut client, mut server) = session(&pair, 560);
    assert_eq!(client.send_early_data(&[1; 40_000]), Ok(40_000));
    assert_eq!(
        server.receive(&client.take_output(), NOW),
        Err(Error::BadRecordMac)
    );
}

#[test]
fn a_ticket_age_off_by_more_than_ten_seconds_refuses_zero_rtt() {
    let pair = early_pair(16_384, |c| c, |s| s);
    for (skew, taken) in [(9u64, true), (11, false)] {
        let (mut client, mut server) = session_at(&pair, 570 + skew, UnixTime(NOW.0 + skew));
        client.send_early_data(b"x").expect("sends");
        server.receive(&client.take_output(), NOW).expect("answers");
        let expected = if taken {
            EarlyData::Accepted
        } else {
            EarlyData::Rejected
        };
        assert_eq!(server.early_data(), expected, "{skew} s");
        assert!(server.is_resumed());
    }
}

#[test]
fn zero_rtt_under_another_alpn_protocol_is_refused() {
    let pair = early_pair(
        16_384,
        |c| c.alpn_protocols(&[b"h2", b"http/1.1"]),
        |s| s.alpn_protocols(&[b"h2"]),
    );
    let pair = with_server(pair, |s| {
        s.max_early_data(16_384).alpn_protocols(&[b"http/1.1"])
    });
    let (mut client, mut server) = session(&pair, 590);
    client.send_early_data(b"h2 bytes").expect("sends");
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(server.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(client.early_data(), EarlyData::Rejected);
}

#[test]
fn zero_rtt_ends_with_a_hello_retry_request() {
    let pair = early_pair(
        16_384,
        |c| {
            c.groups(&[NamedGroup::X25519, NamedGroup::X25519MlKem768])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::X25519]),
    );
    let pair = with_server(pair, |s| {
        s.max_early_data(16_384)
            .groups(&[NamedGroup::X25519MlKem768])
    });
    let (mut client, mut server) = session(&pair, 600);
    client.send_early_data(b"retried").expect("sends");
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.hello_retried() && client.is_resumed());
    assert_eq!(client.early_data(), EarlyData::Rejected);
    assert_eq!(server.early_data(), EarlyData::Rejected);
    assert_eq!(
        client.send_early_data(b"late"),
        Err(Error::EarlyDataUnavailable)
    );
}

/// The client's first flight with its 0-RTT records replaced by `parts`,
/// sealed under the client's early traffic secret.
fn early_flight(pair: &Pair, flight: &[u8], parts: &[(ContentType, &[u8])]) -> Vec<u8> {
    let secret = pair.client_log.secret("CLIENT_EARLY_TRAFFIC_SECRET");
    let suite = crate::CipherSuite::Aes256GcmSha384;
    let mut sealer = Sealer::new(
        TrafficSecret::from_bytes(suite, &secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    let mut out = Vec::new();
    for (content_type, fragment) in records(flight) {
        if content_type != 23 {
            out.extend(record(content_type, &fragment));
        }
    }
    for (content_type, content) in parts {
        let _ = sealer
            .seal(*content_type, content, 0, &mut out)
            .expect("seals");
    }
    out
}

#[test]
fn a_zero_rtt_record_that_fails_to_open_is_bad_record_mac() {
    let pair = early_pair(16_384, |c| c, |s| s);
    let (mut client, mut server) = session(&pair, 610);
    client.send_early_data(b"bytes").expect("sends");
    let mut flight = client.take_output();
    let last = flight.len() - 1;
    flight[last] ^= 1;
    assert_eq!(server.receive(&flight, NOW), Err(Error::BadRecordMac));
}

#[test]
fn a_handshake_message_other_than_end_of_early_data_is_unexpected_message() {
    let pair = early_pair(16_384, |c| c, |s| s);
    let (mut client, mut server) = session(&pair, 620);
    client.send_early_data(b"bytes").expect("sends");
    let flight = client.take_output();
    let mut finished = alloc::vec![20, 0, 0, 48];
    finished.extend([0u8; 48]);
    let forged = early_flight(&pair, &flight, &[(ContentType::Handshake, &finished)]);
    assert_eq!(server.receive(&forged, NOW), Err(Error::UnexpectedMessage));
    // EndOfEarlyData with a body is a decode error.
    let (mut client, mut server) = session(&pair, 630);
    client.send_early_data(b"bytes").expect("sends");
    let flight = client.take_output();
    let forged = early_flight(
        &pair,
        &flight,
        &[(ContentType::Handshake, &[5, 0, 0, 1, 0])],
    );
    assert_eq!(server.receive(&forged, NOW), Err(Error::DecodeError));
}

#[test]
fn zero_rtt_data_cannot_be_sent_without_an_offer() {
    let pair = early_pair(0, |c| c, |s| s);
    let (mut client, mut server) = session(&pair, 640);
    assert_eq!(client.early_data(), EarlyData::NotOffered);
    assert_eq!(
        client.send_early_data(b"x"),
        Err(Error::EarlyDataUnavailable)
    );
    pump(&mut client, &mut server).expect("the connection goes on");
    assert!(client.is_connected() && client.is_resumed());
}
