//! 0-RTT data (RFC 9846 §2.3, §4.3.10, §4.6, §8): sent under a ticket
//! that allows it, taken or refused by the server, never taken twice from
//! one ClientHello, and held to the size the ticket and the server set.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::refusals::{record, records};
use super::resumption::{resumable, run, session, session_at, ticket_key};
use super::{NOW, Pair, connect, ml_dsa_key, pair_with, pump};
use crate::{
    ClientConfigBuilder, ContentType, EarlyData, Error, NamedGroup, Sealer, ServerConfigBuilder,
    SessionStore, TrafficSecret, UnixTime,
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
fn a_client_logs_its_secrets_when_and_in_the_order_openssls_does() {
    // OpenSSL 4.1.1's client logs the server's handshake secret at the
    // ServerHello and its own after the server's Finished, so a refused
    // server flight leaves the server's alone (`tls13-oracle.md`).
    const FULL: [&str; 5] = [
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "EXPORTER_SECRET",
        "SERVER_TRAFFIC_SECRET_0",
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
    ];
    let pair = pair_with(ml_dsa_key(40), |c| c, |s| s);
    let (mut client, mut server, pair) = connect(pair, 505);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(pair.client_log.labels(), FULL);

    let pair = pair_with(ml_dsa_key(40), |c| c, |s| s);
    let (mut client, mut server, pair) = connect(pair, 506);
    server
        .receive(&client.take_output(), NOW)
        .expect("server answers");
    let mut flight = server.take_output();
    let last = flight.len() - 1;
    flight[last] ^= 1;
    assert!(client.receive(&flight, NOW).is_err());
    assert_eq!(pair.client_log.labels(), FULL[..1]);

    // With 0-RTT data, the two early secrets come first.
    let pair = early_pair(16_384, |c| c, |s| s);
    let before = pair.client_log.labels().len();
    let (mut client, mut server) = session(&pair, 507);
    client.send_early_data(b"early").expect("sends");
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(client.early_data(), EarlyData::Accepted);
    let early = ["EARLY_EXPORTER_SECRET", "CLIENT_EARLY_TRAFFIC_SECRET"];
    let expected: Vec<&str> = early.iter().chain(FULL.iter()).copied().collect();
    assert_eq!(pair.client_log.labels()[before..], expected);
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
        .export_keying_material(b"label", Some(b"ctx"), &mut c)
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

/// 0-RTT data sent whole or not at all, as OpenSSL's client sends it: what
/// does not fit what the ticket allows is not sent, and the connection
/// ends with `internal_error` after what was.
#[test]
fn zero_rtt_data_past_the_ticket_s_limit_sent_whole_ends_with_internal_error() {
    let pair = early_pair(100, |c| c, |s| s);
    let (mut client, mut server) = session(&pair, 525);
    assert_eq!(client.send_whole_early_data(&[1; 60]), Ok(()));
    assert_eq!(
        client.send_whole_early_data(&[2; 41]),
        Err(Error::EarlyDataUnavailable)
    );
    assert!(!client.is_handshaking(), "ended");
    assert_eq!(client.early_data_sent(), 60);
    assert_eq!(
        server.receive(&client.take_output(), NOW),
        Err(Error::PeerAlert(crate::AlertDescription::InternalError))
    );
    let mut buf = [0u8; 128];
    assert_eq!(server.read_early_data(&mut buf), 60);
    // A connection that offered no 0-RTT data goes on.
    let pair = early_pair(0, |c| c, |s| s);
    let (mut client, _) = session(&pair, 527);
    assert_eq!(
        client.send_whole_early_data(b"x"),
        Err(Error::EarlyDataUnavailable)
    );
    assert!(client.is_handshaking());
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
fn a_replayed_client_hello_gets_a_full_handshake_and_its_zero_rtt_data_is_refused() {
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
    assert!(!replay.is_resumed(), "the ticket resumes once");
    let mut buf = [0u8; 16];
    assert_eq!(replay.read_early_data(&mut buf), 0);
}

/// 0-RTT taken at T by one server, then the same flight replayed to a
/// second server that shares the anti-replay record, at every second up to
/// T + 11 s, past the freshness check (§8.3), and at the last second of the
/// ticket's lifetime: the record holds the ticket for as long as it lives
/// (§8.1), so none resumes.
#[test]
fn a_replay_to_a_second_server_is_refused_for_the_ticket_s_lifetime() {
    let register = Arc::new(crate::StrikeRegister::new(16));
    let pair = early_pair(16_384, |c| c, |s| s);
    let server = |s: ServerConfigBuilder| {
        s.ticket_key(ticket_key(7))
            .max_early_data(16_384)
            .anti_replay(register.clone())
    };
    let one = pair_with(ml_dsa_key(40), |c| c, server);
    let two = pair_with(ml_dsa_key(40), |c| c, server);
    let at = UnixTime(NOW.0 + 100);
    let mut client = crate::Connection::client(
        Arc::clone(&pair.client),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(545)),
        at,
    )
    .expect("client starts");
    client.send_early_data(b"pay once").expect("sends");
    let flight = client.take_output();
    let mut first = crate::Connection::server(
        Arc::clone(&one.server),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(546)),
    );
    first.receive(&flight, at).expect("takes it");
    assert_eq!(first.early_data(), EarlyData::Accepted);
    // The ticket was issued at NOW, for the default 7,200 s.
    let last = 7200 - 100;
    for late in (0..=11).chain([last]) {
        let mut replay = crate::Connection::server(
            Arc::clone(&two.server),
            alloc::boxed::Box::new(crate::test_support::TestRng::new(547 + late)),
        );
        replay
            .receive(&flight, UnixTime(at.0 + late))
            .expect("answers");
        assert_eq!(replay.early_data(), EarlyData::Rejected, "{late} s later");
        assert!(!replay.is_resumed(), "{late} s later");
    }
}

/// A server whose clock runs 15 s behind the client's refuses the 0-RTT
/// data for its ticket age (§8.3), and the client would send that data
/// again after the handshake (§4.3.10). The same flight replayed once the
/// clocks agree must not have its data taken a second time.
#[test]
fn a_flight_refused_for_its_age_is_not_taken_when_replayed_later() {
    for stateful in [false, true] {
        let (pair, _) = resumable(
            |c| c.early_data(true),
            |s| s.max_early_data(16_384).stateful_tickets(stateful),
        );
        run(&pair, 700);
        let (mut client, mut first) = session_at(&pair, 710, UnixTime(NOW.0 + 20));
        client.send_early_data(b"pay once").expect("sends");
        let flight = client.take_output();
        first
            .receive(&flight, UnixTime(NOW.0 + 5))
            .expect("answers");
        assert_eq!(first.early_data(), EarlyData::Rejected, "{stateful}");
        let mut replay = crate::Connection::server(
            Arc::clone(&pair.server),
            alloc::boxed::Box::new(crate::test_support::TestRng::new(730)),
        );
        replay
            .receive(&flight, UnixTime(NOW.0 + 20))
            .expect("answers");
        assert_eq!(replay.early_data(), EarlyData::Rejected, "{stateful}");
        assert!(!replay.is_resumed(), "{stateful}: the ticket was used");
        let mut buf = [0u8; 16];
        assert_eq!(replay.read_early_data(&mut buf), 0, "{stateful}");
    }
}

/// A register of one record that is full when a ticket first arrives
/// refuses it, and goes on refusing it once the record before it has
/// expired and left room: a register that cannot record a ticket fails
/// closed for as long as that ticket lives.
#[test]
fn a_ticket_a_full_register_refused_stays_refused_once_there_is_room() {
    let register = Arc::new(crate::StrikeRegister::new(1));
    let (pair, store) = resumable(
        |c| c.early_data(true),
        |s| {
            s.max_early_data(16_384)
                .ticket_lifetime(20)
                .anti_replay(register.clone())
        },
    );
    let ticket_at = |seed: u64, at: UnixTime| {
        let (mut client, mut server) = session_at(&pair, seed, at);
        super::pump_at(&mut client, &mut server, at).expect("handshake");
        let ticket = store.take(None).expect("a ticket");
        while store.take(None).is_some() {}
        ticket
    };
    let first = ticket_at(740, NOW);
    let second = ticket_at(742, UnixTime(NOW.0 + 15));
    // The first ticket fills the register until it expires, 20 s on.
    store.put(None, first);
    let at = UnixTime(NOW.0 + 16);
    let (mut client, mut server) = session_at(&pair, 744, at);
    client.send_early_data(b"once").expect("sends");
    server.receive(&client.take_output(), at).expect("answers");
    assert_eq!(server.early_data(), EarlyData::Accepted);
    // The second arrives while the register is full.
    store.put(None, second);
    let at = UnixTime(NOW.0 + 18);
    let (mut client, mut server) = session_at(&pair, 746, at);
    client.send_early_data(b"pay once").expect("sends");
    let flight = client.take_output();
    server.receive(&flight, at).expect("answers");
    assert_eq!(server.early_data(), EarlyData::Rejected, "full");
    // 10 s on, the first ticket and its record have expired, and the
    // flight still passes the freshness check.
    let mut replay = crate::Connection::server(
        Arc::clone(&pair.server),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(748)),
    );
    replay
        .receive(&flight, UnixTime(NOW.0 + 28))
        .expect("answers");
    assert_eq!(replay.early_data(), EarlyData::Rejected, "replayed");
    let mut buf = [0u8; 16];
    assert_eq!(replay.read_early_data(&mut buf), 0);
}

/// A ticket from a server that acknowledged the client's name carries no
/// 0-RTT data to another name (RFC 9846 §4.6.1), as OpenSSL's client
/// refuses it, and still resumes; one from a server that acknowledged no
/// name carries it to any.
#[test]
fn zero_rtt_goes_only_to_the_name_the_server_acknowledged() {
    for (acknowledged, to, offered) in [
        (true, "alpha.example", true),
        (true, "beta.example", false),
        (true, "Alpha.example", false),
        (false, "beta.example", true),
    ] {
        let store = Arc::new(crate::MemorySessionStore::new(16));
        let server = |s: ServerConfigBuilder| {
            let s = s.ticket_key(ticket_key(7)).max_early_data(16_384);
            match acknowledged {
                true => s.certificates_for_name(
                    "alpha.example",
                    alloc::vec![super::identity(ml_dsa_key(40), 1).0],
                ),
                false => s,
            }
        };
        let named = |name: &str| {
            pair_with(
                ml_dsa_key(40),
                |c| {
                    c.session_store(store.clone())
                        .early_data(true)
                        .server_name(name)
                },
                server,
            )
        };
        run(&named("alpha.example"), 760);
        let ticket = store.take(Some("alpha.example")).expect("a ticket");
        // Through a session file, as `s_client -sess_out` and `-sess_in`
        // carry it under another name.
        let der = ticket.to_der().expect("writes");
        let ticket = crate::Ticket::from_der(&der).expect("reads");
        let expected = acknowledged.then_some("alpha.example");
        assert_eq!(ticket.server_name(), expected, "{acknowledged}");
        store.put(Some(to), ticket);
        let pair = named(to);
        let (mut client, mut server) = session(&pair, 762);
        let case = format!("{acknowledged} {to}");
        assert_eq!(client.send_early_data(b"x").is_ok(), offered, "{case}");
        pump(&mut client, &mut server).expect("handshake");
        assert!(client.is_resumed(), "{case}");
        let expected = match offered {
            true => EarlyData::Accepted,
            false => EarlyData::NotOffered,
        };
        assert_eq!(client.early_data(), expected, "{case}");
    }
}

/// A register of two takes each ticket once, keeps it to its expiry in any
/// order of expiry, and when full refuses a third ticket, then every
/// ticket that expires no later, until that ticket has expired; a ticket
/// that expires later is taken once there is room.
#[test]
fn a_full_strike_register_refuses_until_its_records_expire() {
    use crate::AntiReplay;
    let at = |seconds: u64| UnixTime(NOW.0 + seconds);
    let register = crate::StrikeRegister::new(2);
    assert!(register.first_use(&[1; 32], at(30), NOW));
    assert!(register.first_use(&[2; 32], at(10), NOW));
    assert!(!register.first_use(&[1; 32], at(30), at(5)), "seen");
    assert!(!register.first_use(&[3; 32], at(20), at(5)), "full");
    assert_eq!(register.len(), 2);
    // The second has expired and left room, but a ticket that expires no
    // later than the one refused may be that one.
    assert!(!register.first_use(&[3; 32], at(20), at(11)), "refused");
    assert!(!register.first_use(&[4; 32], at(20), at(11)), "as early");
    assert_eq!(register.len(), 1);
    assert!(register.first_use(&[5; 32], at(21), at(11)), "later");
    assert!(
        !register.first_use(&[1; 32], at(30), at(30)),
        "to its expiry"
    );
    assert!(register.first_use(&[1; 32], at(60), at(31)), "after it");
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
fn refused_zero_rtt_data_past_the_skip_budget_is_unexpected_message() {
    // A server that takes no 0-RTT data skips 16,384 bytes and 104 more,
    // each record counted without its tag, as OpenSSL's does.
    let pair = with_server(early_pair(40_000, |c| c, |s| s), |s| s);
    let (mut client, mut server) = session(&pair, 560);
    assert_eq!(client.send_early_data(&[1; 40_000]), Ok(40_000));
    assert_eq!(
        server.receive(&client.take_output(), NOW),
        Err(Error::TooMuchEarlyData)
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
    // The first ClientHello used the ticket up, so the second makes a full
    // handshake, as OpenSSL 4.1.1's server does.
    assert!(client.hello_retried() && !client.is_resumed());
    assert_eq!(client.early_data(), EarlyData::Rejected);
    assert_eq!(server.early_data(), EarlyData::Rejected);
    assert_eq!(
        client.send_early_data(b"late"),
        Err(Error::EarlyDataUnavailable)
    );
}

#[test]
fn refused_zero_rtt_data_after_a_hello_retry_request_is_held_to_the_skip_budget() {
    // Tickets allow 40,000 bytes, and this server, which asks for another
    // share, skips 16,384 and 104 more after its HelloRetryRequest.
    let pair = early_pair(
        40_000,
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
    for (len, fits) in [(16_384 + 102, true), (16_384 + 103, false)] {
        let (mut client, mut server) = session(&pair, 605);
        assert_eq!(client.send_early_data(&alloc::vec![3; len]), Ok(len));
        // Two records, each counted as its content and type byte.
        let result = server.receive(&client.take_output(), NOW);
        let expected = match fits {
            true => Ok(()),
            false => Err(Error::TooMuchEarlyData),
        };
        assert_eq!(result, expected, "{len}");
        assert!(server.hello_retried());
    }
}

#[test]
fn records_too_short_for_a_tag_each_count_against_the_skip_budget() {
    // A refusing server skips 5 bytes and 104 more; each record of 16
    // bytes or less, which cannot hold a tag, counts one.
    let pair = with_server(early_pair(16_384, |c| c, |s| s), |s| {
        s.max_early_data(16_384)
            .accept_early_data(false)
            .recv_max_early_data(5)
    });
    for (count, fits) in [(109, true), (110, false)] {
        let (mut client, mut server) = session(&pair, 615);
        client.send_early_data(b"x").expect("sends");
        let mut flight = Vec::new();
        for (content_type, fragment) in records(&client.take_output()) {
            if content_type != 23 {
                flight.extend(record(content_type, &fragment));
            }
        }
        for at in 0..count {
            flight.extend(record(23, &[at as u8; 16][..1 + at % 16]));
        }
        let expected = match fits {
            true => Ok(()),
            false => Err(Error::TooMuchEarlyData),
        };
        assert_eq!(server.receive(&flight, NOW), expected, "{count}");
    }
}

#[test]
fn a_record_that_fails_to_open_after_one_opened_is_bad_record_mac() {
    // A refusing server skips the 0-RTT records it cannot open only until
    // one opens (§4.3.10); a record that fails after that ends the
    // connection, here one of application data after the handshake.
    let pair = with_server(early_pair(16_384, |c| c, |s| s), |s| {
        s.max_early_data(16_384).accept_early_data(false)
    });
    let (mut client, mut server) = session(&pair, 625);
    client.send_early_data(b"lost").expect("sends");
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(server.early_data(), EarlyData::Rejected);
    client.send(b"after").expect("sends");
    let mut data = client.take_output();
    let last = data.len() - 1;
    data[last] ^= 1;
    assert_eq!(server.receive(&data, NOW), Err(Error::BadRecordMac));
}

/// The client's first flight with its 0-RTT records replaced by `parts`,
/// sealed under the client's early traffic secret.
fn early_flight(pair: &Pair, flight: &[u8], parts: &[(ContentType, &[u8])]) -> Vec<u8> {
    let secret = pair.client_log.secret("CLIENT_EARLY_TRAFFIC_SECRET");
    let suite = crate::tests::DEFAULT_SUITE;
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
    let hash_len = crate::tests::DEFAULT_SUITE.hash_len();
    let mut finished = alloc::vec![20, 0, 0, hash_len as u8];
    finished.resize(4 + hash_len, 0);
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

/// Rewrites the ClientHello at the start of `flight` with `change`, then
/// fills its binders again: the last one for `ticket`, over the ClientHello
/// cut before `binders_len` bytes, and any before it with zeros.
fn rebind(
    flight: &[u8],
    ticket: &crate::Ticket,
    binders_len: usize,
    change: impl FnOnce(&mut Vec<(u16, Vec<u8>)>),
) -> Vec<u8> {
    let rewritten = super::refusals::rewrite_client_hello(flight, change);
    let mut message = rewritten[5..].to_vec();
    let cut = message.len() - binders_len;
    let mut transcript = crate::Transcript::new();
    transcript.select(ticket.suite).expect("suite");
    let hash = transcript.hash_with(&message[..cut]).expect("hash");
    let binder = crate::EarlySecret::new(ticket.suite, Some(ticket.psk.as_bytes()))
        .binder_key(crate::PskKind::Resumption)
        .expect("binder key")
        .finished_key()
        .expect("finished key")
        .verify_data(&hash)
        .expect("binder");
    let at = message.len() - binder.as_bytes().len();
    message[at..].copy_from_slice(binder.as_bytes());
    let mut out = record(22, &message);
    // The 0-RTT records and anything else after the ClientHello.
    for (content_type, fragment) in records(flight).iter().skip(1) {
        out.extend(record(*content_type, fragment));
    }
    out
}

/// The `pre_shared_key` data offering `identities`, each with a binder of
/// `hash_len` zero bytes.
fn offered(identities: &[(&[u8], u32)], hash_len: usize) -> Vec<u8> {
    let mut w = crate::codec::Writer::new();
    w.vec16(|w| {
        for (identity, age) in identities {
            w.vec16(|w| w.bytes(identity));
            w.u32(*age);
        }
    });
    w.vec16(|w| {
        for _ in identities {
            w.vec8(|w| w.bytes(&alloc::vec![0; hash_len]));
        }
    });
    w.finish().expect("fits")
}

#[test]
fn zero_rtt_with_the_second_identity_is_refused() {
    let (pair, store) = resumable(|c| c.early_data(true), |s| s.max_early_data(16_384));
    run(&pair, 650);
    let ticket = store.take(None).expect("a ticket");
    store.put(None, super::resumption::clone_ticket(&ticket));
    let (mut client, mut server) = session(&pair, 660);
    client.send_early_data(b"early").expect("sends");
    let hash_len = ticket.suite.hash_len();
    let flight = rebind(
        &client.take_output(),
        &ticket,
        2 + 2 * (1 + hash_len),
        |extensions| {
            let at = super::refusals::find(extensions, crate::extension::PRE_SHARED_KEY);
            let age = ticket.obfuscated_age(NOW);
            // The first identity carries the same age, so only its place, not
            // a stale age, refuses the 0-RTT data.
            extensions[at].1 = offered(&[(&[7; 64], age), (&ticket.identity, age)], hash_len);
        },
    );
    server.receive(&flight, NOW).expect("answers");
    assert!(server.is_resumed(), "the second identity");
    assert_eq!(server.early_data(), EarlyData::Rejected);
}

#[test]
fn zero_rtt_under_a_ticket_that_allows_none_is_refused() {
    let (pair, store) = resumable(|c| c, |s| s);
    run(&pair, 670);
    let pair = with_server(pair, |s| s.max_early_data(16_384));
    let ticket = store.take(None).expect("a ticket");
    assert_eq!(ticket.max_early_data(), 0);
    store.put(None, super::resumption::clone_ticket(&ticket));
    let (mut client, mut server) = session(&pair, 680);
    let binders_len = 2 + 1 + ticket.suite.hash_len();
    let flight = rebind(&client.take_output(), &ticket, binders_len, |extensions| {
        let at = super::refusals::find(extensions, crate::extension::PRE_SHARED_KEY);
        extensions.insert(at, (crate::extension::EARLY_DATA, Vec::new()));
    });
    server.receive(&flight, NOW).expect("answers");
    assert!(server.is_resumed());
    assert_eq!(server.early_data(), EarlyData::Rejected);
}

#[test]
fn a_server_with_an_anti_replay_record_but_no_0_rtt_limit_refuses_it() {
    let pair = with_server(early_pair(16_384, |c| c, |s| s), |s| {
        s.anti_replay(Arc::new(crate::StrikeRegister::new(16)))
    });
    let (mut client, mut server) = session(&pair, 690);
    client.send_early_data(b"x").expect("sends");
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(server.early_data(), EarlyData::Rejected);
}

#[test]
fn zero_rtt_under_another_suite_of_the_same_hash_is_refused() {
    let both = [
        crate::CipherSuite::Aes128GcmSha256,
        crate::CipherSuite::ChaCha20Poly1305Sha256,
    ];
    let pair = early_pair(
        16_384,
        |c| c.cipher_suites(&both),
        |s| s.cipher_suites(&[crate::CipherSuite::Aes128GcmSha256]),
    );
    let pair = with_server(pair, |s| {
        s.max_early_data(16_384)
            .cipher_suites(&[crate::CipherSuite::ChaCha20Poly1305Sha256])
    });
    let (mut client, mut server) = session(&pair, 700);
    client.send_early_data(b"x").expect("sends");
    pump(&mut client, &mut server).expect("handshake");
    assert!(server.is_resumed());
    assert_eq!(
        server.cipher_suite(),
        Some(crate::CipherSuite::ChaCha20Poly1305Sha256)
    );
    assert_eq!(server.early_data(), EarlyData::Rejected);
}

#[test]
fn early_data_in_encrypted_extensions_without_a_resumption_is_illegal_parameter() {
    let pair = early_pair(16_384, |c| c, |s| s);
    let other = pair_with(ml_dsa_key(40), |c| c, |s| s.ticket_key(ticket_key(9)));
    let pair = Pair {
        server: Arc::clone(&other.server),
        server_log: Arc::clone(&other.server_log),
        ..pair
    };
    let (mut client, mut server) = session(&pair, 710);
    client.send_early_data(b"x").expect("sends");
    server
        .receive(&client.take_output(), NOW)
        .expect("full handshake");
    let secret = pair.server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
    let flight = super::refusals::rewrite_flight(
        &server.take_output(),
        crate::tests::DEFAULT_SUITE,
        &secret,
        |messages| {
            let ee = &mut messages[0];
            ee.extend([0, 42, 0, 0]);
            let block = u16::from_be_bytes([ee[4], ee[5]]) + 4;
            ee[4..6].copy_from_slice(&block.to_be_bytes());
            let len = (ee.len() - 4) as u32;
            ee[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        },
    );
    assert_eq!(client.receive(&flight, NOW), Err(Error::IllegalParameter));
}

#[test]
fn the_agreed_max_fragment_length_holds_the_client_s_records_after_zero_rtt() {
    let pair = early_pair(16_384, |c| c.max_fragment_length(512), |s| s);
    let (mut client, mut server) = session(&pair, 530);
    client.send_early_data(b"early").expect("sends");
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(server.early_data(), EarlyData::Accepted);
    let secret = pair.client_log.secret("CLIENT_TRAFFIC_SECRET_0");
    let mut sealer = Sealer::new(
        TrafficSecret::from_bytes(crate::tests::DEFAULT_SUITE, &secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    for (len, refused) in [(512usize, false), (513, true)] {
        let mut sealed = Vec::new();
        let _ = sealer
            .seal(
                ContentType::ApplicationData,
                &alloc::vec![1; len],
                0,
                &mut sealed,
            )
            .expect("seals");
        let result = server.receive(&sealed, NOW);
        if refused {
            assert_eq!(result, Err(Error::RecordOverflow), "{len} bytes");
        } else {
            assert_eq!(result, Ok(()), "{len} bytes");
        }
    }
}

/// One resumption of `pair` whose client sends `len` bytes of 0-RTT data:
/// what the server's first receive gives and, when the handshake goes on,
/// whether it took the data.
fn send_early(pair: &Pair, seed: u64, len: usize) -> Result<EarlyData, Error> {
    let (mut client, mut server) = session(pair, seed);
    assert_eq!(client.send_early_data(&alloc::vec![9; len]), Ok(len));
    server.receive(&client.take_output(), NOW)?;
    pump(&mut client, &mut server)?;
    Ok(server.early_data())
}

#[test]
fn recv_max_early_data_caps_the_data_taken_apart_from_what_tickets_allow() {
    // The tickets allow 16,384 bytes; this server takes 10, as `s_server
    // -recv_max_early_data 10` does, and ends the 11th byte with
    // unexpected_message.
    let pair = early_pair(16_384, |c| c, |s| s.recv_max_early_data(10));
    let (mut client, _) = session(&pair, 1200);
    let ticket_allows = client.send_early_data(&[1; 16_384]);
    assert_eq!(ticket_allows, Ok(16_384), "the ticket's allowance");
    assert_eq!(send_early(&pair, 1210, 10), Ok(EarlyData::Accepted));
    assert_eq!(send_early(&pair, 1220, 11), Err(Error::TooMuchEarlyData));
}

#[test]
fn recv_max_early_data_caps_the_data_a_refusing_server_skips() {
    // A server that refuses 0-RTT data skips its records less their tags,
    // up to the limit and 104 bytes more: 108 bytes of data in one record
    // under a limit of 5, and not 109, as OpenSSL 4.1.1's server skips
    // them; a limit of 0 skips none.
    let refusing = |recv: u32| {
        early_pair(
            16_384,
            |c| c,
            move |s| s.accept_early_data(false).recv_max_early_data(recv),
        )
    };
    let pair = refusing(5);
    assert_eq!(send_early(&pair, 1230, 108), Ok(EarlyData::Rejected));
    assert_eq!(send_early(&pair, 1240, 109), Err(Error::TooMuchEarlyData));
    let pair = refusing(0);
    assert_eq!(send_early(&pair, 1250, 1), Err(Error::TooMuchEarlyData));
}

#[test]
fn a_server_that_refuses_early_data_still_allows_it_in_its_tickets() {
    // As `s_server -max_early_data 100` without `-early_data`: the
    // tickets allow 100 bytes, and the server refuses them.
    let (pair, store) = resumable(
        |c| c.early_data(true),
        |s| s.max_early_data(100).accept_early_data(false),
    );
    run(&pair, 1260);
    let ticket = store.take(None).expect("a ticket");
    assert_eq!(ticket.max_early_data(), 100);
    store.put(None, ticket);
    assert_eq!(send_early(&pair, 1270, 100), Ok(EarlyData::Rejected));
}
