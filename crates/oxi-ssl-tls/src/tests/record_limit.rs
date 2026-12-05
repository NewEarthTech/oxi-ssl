//! `record_size_limit` (RFC 8449): each side holds its protected records
//! to the limit the peer sent, refuses a larger record with
//! `record_overflow`, and refuses a limit under 64.

use alloc::vec::Vec;

use super::refusals::{find, records, rewrite_client_hello, rewrite_flight};
use super::{NOW, Pair, connect, ml_dsa_key, pair_with};
use crate::extension::RECORD_SIZE_LIMIT;
use crate::message::kind;
use crate::{CipherSuite, ClientConfig, ContentType, Error, Sealer, ServerConfig, TrafficSecret};

const SUITE: CipherSuite = CipherSuite::Aes256GcmSha384;
const TAG: usize = 16;

/// Runs a handshake and an exchange of 20,000 bytes each way, and returns
/// the longest protected record each side sent after its first protected
/// one: (client's, server's).
fn longest_records(pair: Pair) -> (usize, usize) {
    let (mut client, mut server, _) = connect(pair, 1000);
    let mut client_records = Vec::new();
    let mut server_records = Vec::new();
    let data = alloc::vec![5u8; 20_000];
    let mut sent = false;
    for _ in 0..16 {
        if !sent && client.is_connected() && server.is_connected() {
            client.send(&data).expect("client sends");
            server.send(&data).expect("server sends");
            sent = true;
        }
        let to_server = client.take_output();
        let to_client = server.take_output();
        if to_server.is_empty() && to_client.is_empty() {
            break;
        }
        client_records.extend(records(&to_server));
        server_records.extend(records(&to_client));
        server.receive(&to_server, NOW).expect("server");
        client.receive(&to_client, NOW).expect("client");
    }
    let mut buf = alloc::vec![0u8; 30_000];
    assert_eq!(server.read(&mut buf), 20_000);
    assert_eq!(client.read(&mut buf), 20_000);
    let longest = |sent: &[(u8, Vec<u8>)]| {
        sent.iter()
            .filter(|(content_type, _)| *content_type == 23)
            .map(|(_, fragment)| fragment.len() - TAG)
            .max()
            .expect("protected records")
    };
    (longest(&client_records), longest(&server_records))
}

#[test]
fn each_side_holds_its_records_to_the_peer_s_limit() {
    let pair = pair_with(
        ml_dsa_key(90),
        |c| c.record_size_limit(512),
        |s| s.record_size_limit(256),
    );
    let (client, server) = longest_records(pair);
    assert_eq!(server, 512, "the client's limit on the server's records");
    // The client's ClientHello and its first protected records go out
    // before it reads the server's limit; its application data after.
    assert_eq!(client, 256, "the server's limit on the client's records");
}

#[test]
fn a_server_answers_a_client_s_limit_with_2_14_plus_1_by_default() {
    let pair = pair_with(ml_dsa_key(91), |c| c.record_size_limit(64), |s| s);
    let (client, server) = longest_records(pair);
    assert_eq!(server, 64);
    assert_eq!(client, (1 << 14) + 1);
}

#[test]
fn without_the_client_s_limit_neither_side_has_one() {
    let pair = pair_with(ml_dsa_key(92), |c| c, |s| s.record_size_limit(128));
    let (client, server) = longest_records(pair);
    assert_eq!((client, server), ((1 << 14) + 1, (1 << 14) + 1));
}

#[test]
fn a_record_over_the_limit_sent_is_record_overflow() {
    let pair = pair_with(
        ml_dsa_key(93),
        |c| c.record_size_limit(16_385),
        |s| s.record_size_limit(256),
    );
    let (mut client, mut server, pair) = connect(pair, 1010);
    super::pump(&mut client, &mut server).expect("handshake");
    let secret = pair.client_log.secret("CLIENT_TRAFFIC_SECRET_0");
    let mut sealer = Sealer::new(
        TrafficSecret::from_bytes(SUITE, &secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    for (len, refused) in [(255usize, false), (256, true)] {
        let mut record = Vec::new();
        let _ = sealer
            .seal(
                ContentType::ApplicationData,
                &alloc::vec![1; len],
                0,
                &mut record,
            )
            .expect("seals");
        let result = server.receive(&record, NOW);
        if refused {
            assert_eq!(result, Err(Error::RecordOverflow), "{len} bytes");
        } else {
            assert_eq!(result, Ok(()), "{len} bytes");
        }
    }
}

#[test]
fn a_limit_under_64_is_illegal_parameter_both_ways() {
    let pair = pair_with(ml_dsa_key(94), |c| c.record_size_limit(64), |s| s);
    let (mut client, mut server, _) = connect(pair, 1020);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        let at = find(extensions, RECORD_SIZE_LIMIT);
        extensions[at].1 = alloc::vec![0, 63];
    });
    assert_eq!(server.receive(&hello, NOW), Err(Error::IllegalParameter));

    let pair = pair_with(ml_dsa_key(95), |c| c.record_size_limit(64), |s| s);
    let (mut client, mut server, pair) = connect(pair, 1030);
    server.receive(&client.take_output(), NOW).expect("answers");
    let secret = pair.server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
    let flight = rewrite_flight(&server.take_output(), SUITE, &secret, |messages| {
        assert_eq!(messages[0][0], kind::ENCRYPTED_EXTENSIONS);
        let ee = &mut messages[0];
        let at = ee
            .windows(4)
            .position(|window| window == [0, 28, 0, 2])
            .expect("record_size_limit");
        ee[at + 4..at + 6].copy_from_slice(&[0, 63]);
    });
    assert_eq!(client.receive(&flight, NOW), Err(Error::IllegalParameter));
}

#[test]
fn a_limit_outside_64_to_2_14_plus_1_is_refused_by_the_builder() {
    let verifier = super::identity(ml_dsa_key(96), 9).1;
    for limit in [63u16, 16_386] {
        assert_eq!(
            ClientConfig::builder(alloc::sync::Arc::clone(&verifier))
                .record_size_limit(limit)
                .build()
                .err(),
            Some(Error::InvalidConfig)
        );
        let (certified, _) = super::identity(ml_dsa_key(96), 9);
        assert_eq!(
            ServerConfig::builder(alloc::vec![certified])
                .record_size_limit(limit)
                .build()
                .err(),
            Some(Error::InvalidConfig)
        );
    }
}
