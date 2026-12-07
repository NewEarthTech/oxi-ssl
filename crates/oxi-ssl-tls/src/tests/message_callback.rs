//! The message callback (SSL_CTX_set_msg_callback(3)): what each side
//! reports, in the order, granularity, and versions both oracles' `-msg`
//! show (docs/research/tls13-oracle.md), and the peer's mirror of it:
//! every record header and message one side reports sending, the other
//! reports receiving.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::Mutex;

use super::refusals::records;
use super::resumption::{resumable, session};
use super::{NOW, Pair, connect, identity, ml_dsa_key, p256_key, pair_with};
use crate::{
    ClientAuth, ClientConfigBuilder, Connection, Direction, Error, Message, MessageCallback,
    MessageKind, NamedGroup, ProtocolVersion, ServerConfigBuilder,
};

/// One report, owned.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Report {
    direction: Direction,
    version: u16,
    kind: MessageKind,
    bytes: Vec<u8>,
}

/// Keeps every report, in order.
#[derive(Default)]
struct Recorder(Mutex<Vec<Report>>);

impl MessageCallback for Recorder {
    fn message(&self, message: &Message<'_>) {
        self.0.lock().expect("lock").push(Report {
            direction: message.direction,
            version: message.version,
            kind: message.kind,
            bytes: message.bytes.to_vec(),
        });
    }
}

impl Recorder {
    fn reports(&self) -> Vec<Report> {
        self.0.lock().expect("lock").clone()
    }

    fn lines(&self) -> Vec<String> {
        self.reports().iter().map(line).collect()
    }

    fn of(&self, direction: Direction) -> Vec<Report> {
        self.reports()
            .into_iter()
            .filter(|report| report.direction == direction)
            .collect()
    }
}

/// A report as one line: the direction, the version, and what it is: a
/// header's outer type, an inner type, a handshake message's type, an
/// alert's two bytes.
fn line(report: &Report) -> String {
    let direction = match report.direction {
        Direction::Sent => '>',
        Direction::Received => '<',
    };
    let first = report.bytes.first().copied().unwrap_or(0);
    let what = match report.kind {
        MessageKind::RecordHeader => alloc::format!("header {first}"),
        MessageKind::InnerContentType => alloc::format!("inner {first}"),
        MessageKind::ChangeCipherSpec => "change_cipher_spec".into(),
        MessageKind::Alert => alloc::format!("alert {:02x?}", report.bytes),
        MessageKind::Handshake => alloc::format!("handshake {first}"),
    };
    alloc::format!("{direction} {:04x} {what}", report.version)
}

/// Both sides' recorders.
struct Observed {
    client: Arc<Recorder>,
    server: Arc<Recorder>,
}

/// `client` and `server` configurations with a recorder each.
fn observed(
    client: impl FnOnce(ClientConfigBuilder) -> ClientConfigBuilder,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> (
    Observed,
    impl FnOnce(ClientConfigBuilder) -> ClientConfigBuilder,
    impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) {
    let seen = Observed {
        client: Arc::new(Recorder::default()),
        server: Arc::new(Recorder::default()),
    };
    let (c, s) = (Arc::clone(&seen.client), Arc::clone(&seen.server));
    (
        seen,
        move |b: ClientConfigBuilder| client(b).message_callback(c),
        move |b: ServerConfigBuilder| server(b).message_callback(s),
    )
}

/// The bytes each side wrote, as they went over the wire.
#[derive(Default)]
struct Wire {
    client: Vec<u8>,
    server: Vec<u8>,
}

/// Moves bytes both ways until neither side has more, keeping a copy, and
/// returns the first error either side hit.
fn pump(client: &mut Connection, server: &mut Connection, wire: &mut Wire) -> Result<(), Error> {
    for _ in 0..32 {
        let to_server = client.take_output();
        let to_client = server.take_output();
        if to_server.is_empty() && to_client.is_empty() {
            return Ok(());
        }
        wire.client.extend_from_slice(&to_server);
        wire.server.extend_from_slice(&to_client);
        if !to_server.is_empty() {
            server.receive(&to_server, NOW)?;
        }
        if !to_client.is_empty() {
            client.receive(&to_client, NOW)?;
        }
    }
    Ok(())
}

/// A handshake, a line of data each way, and both `close_notify`s.
fn converse(client: &mut Connection, server: &mut Connection, wire: &mut Wire) {
    pump(client, server, wire).expect("handshake");
    assert!(client.is_connected(), "client: {:?}", client.error());
    assert!(server.is_connected(), "server: {:?}", server.error());
    client.send(b"ping\n").expect("client sends");
    pump(client, server, wire).expect("ping");
    server.send(b"pong\n").expect("server sends");
    pump(client, server, wire).expect("pong");
    client.close().expect("client closes");
    pump(client, server, wire).expect("close");
    server.close().expect("server closes");
    pump(client, server, wire).expect("close");
    assert!(client.peer_closed() && server.peer_closed());
}

/// What a sender reported sending, as its peer reports receiving it, as
/// both oracles do: in the received direction, an inner content type under
/// 0x0304 where the sender's is 0x0303, no TLS 1.2 `change_cipher_spec`
/// message (the receiver reports its header alone), and, since each side
/// labels a message with its own version before the version is settled,
/// messages compared without their versions.
fn as_received(sent: &[Report]) -> Vec<Report> {
    sent.iter()
        .filter(|report| {
            !(report.kind == MessageKind::ChangeCipherSpec && report.version == 0x0303)
        })
        .map(|report| {
            assert_eq!(report.direction, Direction::Sent);
            let version = match report.kind {
                MessageKind::RecordHeader => report.version,
                MessageKind::InnerContentType => {
                    assert_eq!(report.version, 0x0303, "a sent inner type");
                    0x0304
                }
                _ => 0,
            };
            Report {
                direction: Direction::Received,
                version,
                ..report.clone()
            }
        })
        .collect()
}

fn without_message_versions(received: Vec<Report>) -> Vec<Report> {
    received
        .into_iter()
        .map(|report| match report.kind {
            MessageKind::RecordHeader | MessageKind::InnerContentType => report,
            _ => Report {
                version: 0,
                ..report
            },
        })
        .collect()
}

/// The headers of the records in `wire`, in order.
fn headers(wire: &[u8]) -> Vec<Vec<u8>> {
    let mut headers = Vec::new();
    let mut at = 0;
    while let Some(header) = wire.get(at..at + 5) {
        headers.push(header.to_vec());
        at += 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
    }
    headers
}

/// Checks that each side reports the records it wrote, header for header,
/// and that each side's received reports mirror the other's sent ones.
fn check_mirror(seen: &Observed, wire: &Wire, case: &str) {
    for (recorder, written, side) in [
        (&seen.client, &wire.client, "client"),
        (&seen.server, &wire.server, "server"),
    ] {
        let reported: Vec<Vec<u8>> = recorder
            .of(Direction::Sent)
            .into_iter()
            .filter(|report| report.kind == MessageKind::RecordHeader)
            .map(|report| report.bytes)
            .collect();
        assert_eq!(reported, headers(written), "{case}: {side}'s headers");
    }
    assert_eq!(
        without_message_versions(seen.server.of(Direction::Received)),
        as_received(&seen.client.of(Direction::Sent)),
        "{case}: what the server received"
    );
    assert_eq!(
        without_message_versions(seen.client.of(Direction::Received)),
        as_received(&seen.server.of(Direction::Sent)),
        "{case}: what the client received"
    );
}

/// The opening lines both sides of a full TLS 1.3 handshake report: the
/// server's encrypted flight is one record, so its four messages follow
/// one header and one inner type.
const TLS13_CLIENT: [&str; 17] = [
    "> 0301 header 22",
    "> 0304 handshake 1",
    "< 0303 header 22",
    "< 0304 handshake 2",
    "< 0303 header 20",
    "< 0304 change_cipher_spec",
    "< 0303 header 23",
    "< 0304 inner 22",
    "< 0304 handshake 8",
    "< 0304 handshake 11",
    "< 0304 handshake 15",
    "< 0304 handshake 20",
    "> 0303 header 20",
    "> 0304 change_cipher_spec",
    "> 0303 header 23",
    "> 0303 inner 22",
    "> 0304 handshake 20",
];

const TLS13_SERVER: [&str; 17] = [
    "< 0301 header 22",
    "< 0304 handshake 1",
    "> 0303 header 22",
    "> 0304 handshake 2",
    "> 0303 header 20",
    "> 0304 change_cipher_spec",
    "> 0303 header 23",
    "> 0303 inner 22",
    "> 0304 handshake 8",
    "> 0304 handshake 11",
    "> 0304 handshake 15",
    "> 0304 handshake 20",
    "< 0303 header 20",
    "< 0304 change_cipher_spec",
    "< 0303 header 23",
    "< 0304 inner 22",
    "< 0304 handshake 20",
];

/// Data and the two `close_notify`s, from the client's side: a header and
/// an inner type for data, and the alert after its record's.
const TLS13_CLIENT_AFTER: [&str; 10] = [
    "> 0303 header 23",
    "> 0303 inner 23",
    "< 0303 header 23",
    "< 0304 inner 23",
    "> 0303 header 23",
    "> 0303 inner 21",
    "> 0304 alert [01, 00]",
    "< 0303 header 23",
    "< 0304 inner 21",
    "< 0304 alert [01, 00]",
];

#[test]
fn a_tls13_conversation_reports_each_record_then_the_messages_it_ends() {
    let (seen, c, s) = observed(|c| c, |s| s);
    let (mut client, mut server, _) = connect(pair_with(ml_dsa_key(60), c, s), 600);
    let mut wire = Wire::default();
    converse(&mut client, &mut server, &mut wire);
    let mut client_lines = seen.client.lines();
    assert_eq!(
        client_lines.split_off(TLS13_CLIENT.len()),
        TLS13_CLIENT_AFTER
    );
    assert_eq!(client_lines, TLS13_CLIENT);
    let server_lines = seen.server.lines();
    assert_eq!(&server_lines[..TLS13_SERVER.len()], TLS13_SERVER);
    check_mirror(&seen, &wire, "TLS 1.3");
}

#[test]
fn a_tls12_change_cipher_spec_is_reported_sent_and_not_received() {
    let (seen, c, s) = observed(|c| c, |s| s.protocol_versions(&[ProtocolVersion::Tls12]));
    let (mut client, mut server, _) = connect(pair_with(p256_key(61), c, s), 610);
    let mut wire = Wire::default();
    converse(&mut client, &mut server, &mut wire);
    let lines = seen.client.lines();
    // The client offers TLS 1.3 too, so it labels the ServerHello with its
    // highest version, and what follows with TLS 1.2.
    assert_eq!(
        &lines[..14],
        [
            "> 0301 header 22",
            "> 0304 handshake 1",
            "< 0303 header 22",
            "< 0304 handshake 2",
            "< 0303 header 22",
            "< 0303 handshake 11",
            "< 0303 header 22",
            "< 0303 handshake 12",
            "< 0303 header 22",
            "< 0303 handshake 14",
            "> 0303 header 22",
            "> 0303 handshake 16",
            "> 0303 header 20",
            "> 0303 change_cipher_spec",
        ]
    );
    let server_lines = seen.server.lines();
    assert_eq!(
        server_lines[..2],
        ["< 0301 header 22", "< 0304 handshake 1"],
        "a server labels a ClientHello TLS 1.3 whatever versions it takes"
    );
    let received_ccs = seen
        .server
        .of(Direction::Received)
        .iter()
        .filter(|report| report.kind == MessageKind::ChangeCipherSpec)
        .count();
    assert_eq!(received_ccs, 0);
    assert!(
        seen.reports_of_kind(MessageKind::InnerContentType)
            .is_empty(),
        "TLS 1.2 records have no inner type"
    );
    check_mirror(&seen, &wire, "TLS 1.2");
}

impl Observed {
    fn reports_of_kind(&self, kind: MessageKind) -> Vec<Report> {
        self.client
            .reports()
            .into_iter()
            .chain(self.server.reports())
            .filter(|report| report.kind == kind)
            .collect()
    }
}

#[test]
fn every_handshake_shape_mirrors_on_the_other_side() {
    type Build = fn(ClientConfigBuilder) -> ClientConfigBuilder;
    type BuildServer = fn(ServerConfigBuilder) -> ServerConfigBuilder;
    let cases: [(&str, Build, BuildServer); 8] = [
        ("TLS 1.3", |c| c, |s| s),
        (
            "HelloRetryRequest",
            |c| {
                c.groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
                    .key_shares(&[NamedGroup::X25519])
            },
            |s| s.groups(&[NamedGroup::Secp256r1]),
        ),
        ("a cookie", |c| c, |s| s.hello_retry_cookie(true)),
        (
            "TLS 1.2 client",
            |c| c.protocol_versions(&[ProtocolVersion::Tls12]),
            |s| s,
        ),
        (
            "no middlebox compatibility",
            |c| c.middlebox_compatibility(false),
            |s| s,
        ),
        (
            "records of 64 bytes",
            |c| c.record_size_limit(64),
            |s| s.record_size_limit(64),
        ),
        (
            "TLS 1.3, stapled",
            |c| c.status_request(true),
            |s| {
                s.ocsp_stapler(super::stapling::Fixed::new(&[Some(
                    crate::test_support::TRY_LATER,
                )]))
            },
        ),
        (
            "TLS 1.2, stapled",
            |c| {
                c.protocol_versions(&[ProtocolVersion::Tls12])
                    .status_request(true)
            },
            |s| {
                s.ocsp_stapler(super::stapling::Fixed::new(&[Some(
                    crate::test_support::TRY_LATER,
                )]))
            },
        ),
    ];
    for (index, (case, client, server)) in cases.into_iter().enumerate() {
        let (seen, c, s) = observed(client, server);
        let (mut client, mut server, _) =
            connect(pair_with(p256_key(62), c, s), 620 + index as u64);
        let mut wire = Wire::default();
        converse(&mut client, &mut server, &mut wire);
        check_mirror(&seen, &wire, case);
    }
}

#[test]
fn a_tls12_certificate_status_is_reported_between_the_certificate_and_the_key_exchange() {
    // Each message in a record of its own, as both oracles' servers send
    // them and print them (docs/research/cli-s-client-server.md).
    let (seen, c, s) = observed(
        |c| {
            c.protocol_versions(&[ProtocolVersion::Tls12])
                .status_request(true)
        },
        |s| {
            s.ocsp_stapler(super::stapling::Fixed::new(&[Some(
                crate::test_support::TRY_LATER,
            )]))
        },
    );
    let (mut client, mut server, _) = connect(pair_with(p256_key(63), c, s), 630);
    let mut wire = Wire::default();
    converse(&mut client, &mut server, &mut wire);
    let received: Vec<String> = seen
        .client
        .lines()
        .into_iter()
        .filter(|line| line.starts_with('<'))
        .take(10)
        .collect();
    assert_eq!(
        received,
        [
            "< 0303 header 22",
            "< 0303 handshake 2",
            "< 0303 header 22",
            "< 0303 handshake 11",
            "< 0303 header 22",
            "< 0303 handshake 22",
            "< 0303 header 22",
            "< 0303 handshake 12",
            "< 0303 header 22",
            "< 0303 handshake 14",
        ]
    );
    let status = seen
        .client
        .of(Direction::Received)
        .into_iter()
        .find(|report| report.kind == MessageKind::Handshake && report.bytes[0] == 22)
        .expect("the CertificateStatus");
    assert_eq!(status.bytes, [22, 0, 0, 9, 1, 0, 0, 5, 0x30, 3, 10, 1, 3]);
}

#[test]
fn a_message_spanning_records_comes_after_the_last_of_them() {
    // The client takes records of 64 bytes at most: the server seals its
    // flight in 63 bytes of content per record, EncryptedExtensions and
    // the start of the Certificate in the first.
    let (seen, c, s) = observed(|c| c.record_size_limit(64), |s| s);
    let (mut client, mut server, _) = connect(pair_with(ml_dsa_key(63), c, s), 630);
    let mut wire = Wire::default();
    converse(&mut client, &mut server, &mut wire);
    check_mirror(&seen, &wire, "spanning");
    let received = seen.client.of(Direction::Received);
    let at = |message_type: u8| {
        received
            .iter()
            .position(|report| {
                report.kind == MessageKind::Handshake && report.bytes[0] == message_type
            })
            .expect("the message")
    };
    let (extensions, certificate) = (at(8), at(11));
    let between = &received[extensions + 1..certificate];
    assert!(between.chunks(2).all(|pair| {
        pair.len() == 2
            && pair[0].kind == MessageKind::RecordHeader
            && pair[1].kind == MessageKind::InnerContentType
    }));
    // The Certificate ends in record ceil((EE + Certificate) / 63), the
    // first of which came before EncryptedExtensions.
    let ends_at =
        (received[extensions].bytes.len() + received[certificate].bytes.len()).div_ceil(63);
    assert!(
        ends_at > 10,
        "a Certificate of {} bytes",
        received[certificate].bytes.len()
    );
    assert_eq!(between.len() / 2, ends_at - 1);
}

#[test]
fn client_authentication_resumption_0_rtt_and_key_updates_mirror() {
    // TLS 1.3 client authentication: the client's Certificate,
    // CertificateVerify, and Finished in one record.
    let (client_identity, trusts_client) = identity(p256_key(64), 7);
    let (seen, c, s) = observed(
        |c| c.client_certificate(client_identity),
        |s| s.client_auth(ClientAuth::Required(trusts_client)),
    );
    let (mut client, mut server, _) = connect(pair_with(ml_dsa_key(64), c, s), 640);
    let mut wire = Wire::default();
    converse(&mut client, &mut server, &mut wire);
    check_mirror(&seen, &wire, "client authentication");
    let flight: Vec<String> = seen.client.of(Direction::Sent)[4..9]
        .iter()
        .map(line)
        .collect();
    assert_eq!(
        flight,
        [
            "> 0303 header 23",
            "> 0303 inner 22",
            "> 0304 handshake 11",
            "> 0304 handshake 15",
            "> 0304 handshake 20",
        ]
    );

    // Resumption with tickets, then 0-RTT data taken, then key updates.
    let (seen, c, s) = observed(|c| c.early_data(true), |s| s.max_early_data(1024));
    let (pair, _) = resumable(c, s);
    for (index, early) in [false, true].into_iter().enumerate() {
        let (mut client, mut server) = session(&pair, 650 + 10 * index as u64);
        if early {
            assert_eq!(client.send_early_data(b"early\n"), Ok(6));
        }
        let mut wire = Wire::default();
        pump(&mut client, &mut server, &mut wire).expect("handshake");
        client.update_keys(true).expect("key update");
        pump(&mut client, &mut server, &mut wire).expect("key updates");
        server.update_keys(false).expect("key update");
        pump(&mut client, &mut server, &mut wire).expect("key update");
        check_mirror(&seen, &wire, if early { "0-RTT" } else { "tickets" });
        clear(&seen);
    }
}

fn clear(seen: &Observed) {
    seen.client.0.lock().expect("lock").clear();
    seen.server.0.lock().expect("lock").clear();
}

fn resumable_pair(
    client: impl FnOnce(ClientConfigBuilder) -> ClientConfigBuilder,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> (Observed, Pair) {
    let (seen, c, s) = observed(client, server);
    let (pair, _) = resumable(c, s);
    (seen, pair)
}

#[test]
fn refused_0_rtt_records_are_reported_by_their_header_alone() {
    let (seen, pair) = resumable_pair(|c| c.early_data(true), |s| s.max_early_data(1024));
    let (mut client, mut server) = session(&pair, 670);
    pump(&mut client, &mut server, &mut Wire::default()).expect("first");
    clear(&seen);
    // The same client against a server whose tickets it cannot open.
    let (other_seen, c, s) = observed(|c| c, |s| s.max_early_data(1024));
    let other = pair_with(ml_dsa_key(40), c, s);
    let mut client = Connection::client(
        Arc::clone(&pair.client),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(671)),
        NOW,
    )
    .expect("client starts");
    let mut server = Connection::server(
        Arc::clone(&other.server),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(672)),
    );
    assert_eq!(client.send_early_data(b"early\n"), Ok(6));
    pump(&mut client, &mut server, &mut Wire::default()).expect("handshake");
    assert!(server.is_connected(), "{:?}", server.error());
    let sent: Vec<String> = seen.client.of(Direction::Sent)[..6]
        .iter()
        .map(line)
        .collect();
    assert_eq!(
        sent,
        [
            "> 0301 header 22",
            "> 0304 handshake 1",
            "> 0303 header 20",
            "> 0304 change_cipher_spec",
            "> 0303 header 23",
            "> 0303 inner 23",
        ]
    );
    let received: Vec<String> = other_seen.server.of(Direction::Received)[..5]
        .iter()
        .map(line)
        .collect();
    assert_eq!(
        received,
        [
            "< 0301 header 22",
            "< 0304 handshake 1",
            "< 0303 header 20",
            "< 0304 change_cipher_spec",
            "< 0303 header 23",
        ]
    );
    assert_eq!(
        line(&other_seen.server.of(Direction::Received)[5]),
        "< 0303 header 23",
        "the next record, the Finished, after the refused data's header alone"
    );
}

#[test]
fn a_server_labels_a_refusal_by_the_version_it_could_not_agree() {
    // A server of TLS 1.3 alone against a client of TLS 1.2 alone labels
    // its protocol_version alert with the ClientHello's legacy_version;
    // a client of TLS 1.2 labels its ClientHello TLS 1.2.
    let (seen, c, s) = observed(
        |c| c.protocol_versions(&[ProtocolVersion::Tls12]),
        |s| s.protocol_versions(&[ProtocolVersion::Tls13]),
    );
    let (mut client, mut server, _) = connect(pair_with(p256_key(68), c, s), 680);
    let mut wire = Wire::default();
    assert!(pump(&mut client, &mut server, &mut wire).is_err());
    let _ = client.receive(&server.take_output(), NOW);
    assert_eq!(
        seen.server.lines(),
        [
            "< 0301 header 22",
            "< 0304 handshake 1",
            "> 0303 header 21",
            "> 0303 alert [02, 46]",
        ]
    );
    assert_eq!(
        seen.client.lines(),
        [
            "> 0301 header 22",
            "> 0303 handshake 1",
            "< 0303 header 21",
            "< 0303 alert [02, 46]",
        ]
    );
    // After agreeing TLS 1.3, a refusal for another reason is TLS 1.3's.
    let (seen, c, s) = observed(
        |c| c.cipher_suites(&[crate::CipherSuite::Aes128GcmSha256]),
        |s| s.cipher_suites(&[crate::CipherSuite::ChaCha20Poly1305Sha256]),
    );
    let (mut client, mut server, _) = connect(pair_with(p256_key(69), c, s), 690);
    assert!(pump(&mut client, &mut server, &mut Wire::default()).is_err());
    assert_eq!(
        seen.server.lines()[2..],
        ["> 0303 header 21", "> 0304 alert [02, 28]"]
    );
}

#[test]
fn an_alert_in_the_clear_under_record_protection_has_an_inner_type() {
    // OpenSSL's client refuses a certificate before it has a write key,
    // so its alert comes in the clear; both oracles' servers report the
    // record's type as its inner type.
    let (seen, c, s) = observed(|c| c, |s| s);
    let (mut client, mut server, _) = connect(pair_with(ml_dsa_key(70), c, s), 700);
    server
        .receive(&client.take_output(), NOW)
        .expect("ClientHello");
    assert_eq!(
        server.receive(&[21, 3, 3, 0, 2, 2, 48], NOW),
        Err(Error::PeerAlert(crate::AlertDescription::UnknownCa))
    );
    let lines = seen.server.lines();
    assert_eq!(
        lines[lines.len() - 3..],
        [
            "< 0303 header 21",
            "< 0304 inner 21",
            "< 0304 alert [02, 30]"
        ]
    );
}

#[test]
fn a_record_that_fails_to_open_is_reported_before_the_alert_it_draws() {
    let (seen, c, s) = observed(|c| c, |s| s);
    let (mut client, mut server, _) = connect(pair_with(ml_dsa_key(71), c, s), 710);
    let mut wire = Wire::default();
    pump(&mut client, &mut server, &mut wire).expect("handshake");
    client.send(b"ping\n").expect("sends");
    let mut record = client.take_output();
    let last = record.len() - 1;
    record[last] ^= 1;
    assert_eq!(server.receive(&record, NOW), Err(Error::BadRecordMac));
    let lines = seen.server.lines();
    assert_eq!(
        lines[lines.len() - 4..],
        [
            "< 0303 header 23",
            "> 0303 header 23",
            "> 0303 inner 21",
            "> 0304 alert [02, 14]",
        ]
    );
    assert_eq!(
        records(&server.take_output()).len(),
        1,
        "the alert is the one record written"
    );
}

#[test]
fn a_server_reports_its_flight_before_the_0_rtt_data_behind_the_client_hello() {
    // Both oracles' servers report their answer to a ClientHello before the
    // records that came behind it, 0-RTT data among them.
    let (seen, pair) = resumable_pair(|c| c.early_data(true), |s| s.max_early_data(1024));
    let (mut client, mut server) = session(&pair, 730);
    pump(&mut client, &mut server, &mut Wire::default()).expect("first");
    clear(&seen);
    let (mut client, mut server) = session(&pair, 740);
    assert_eq!(client.send_early_data(b"early\n"), Ok(6));
    server
        .receive(&client.take_output(), NOW)
        .expect("the ClientHello and the 0-RTT data");
    assert_eq!(
        seen.server.lines(),
        [
            "< 0301 header 22",
            "< 0304 handshake 1",
            "> 0303 header 22",
            "> 0304 handshake 2",
            "> 0303 header 20",
            "> 0304 change_cipher_spec",
            "> 0303 header 23",
            "> 0303 inner 22",
            "> 0304 handshake 8",
            "> 0304 handshake 20",
            "< 0303 header 20",
            "< 0304 change_cipher_spec",
            "< 0303 header 23",
            "< 0304 inner 23",
        ]
    );
}
