//! The record settings of `s_client` and `s_server`: `max_send_fragment`,
//! which holds every record a side sends, its hello included; TLS 1.3's
//! record padding (§5.4); and `max_fragment_length` (RFC 6066 §4), which a
//! client offers and a server echoes, after which both sides hold their
//! records to it and refuse a longer one with `record_overflow`.

use alloc::vec::Vec;

use super::refusals::{find, record, records, rewrite_client_hello, rewrite_flight};
use super::tls12::key_for;
use super::tls12_refusals::Keys;
use super::{NOW, Pair, connect, ml_dsa_key, pair_with, pump};
use crate::extension::MAX_FRAGMENT_LENGTH;
use crate::message::kind;
use crate::{
    CipherSuite, ClientConfig, ContentType, Error, ProtocolVersion, Sealer, ServerConfig,
    Tls12CipherSuite, TrafficSecret,
};

const SUITE: CipherSuite = crate::tests::DEFAULT_SUITE;
const TAG: usize = 16;
const TLS12: &[ProtocolVersion] = &[ProtocolVersion::Tls12];
/// AES-GCM in TLS 1.2: an 8-byte explicit nonce and a 16-byte tag.
const GCM12: Tls12CipherSuite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
const GCM12_OVERHEAD: usize = 8 + TAG;

/// Records as (content type, fragment).
type Records = Vec<(u8, Vec<u8>)>;

/// Every record each side sent through a handshake and 5,000 bytes each
/// way, then a `close_notify` each way: (client's, server's).
fn exchange(pair: Pair) -> (Records, Records) {
    let (mut client, mut server, _) = connect(pair, 1100);
    let (mut sent_by_client, mut sent_by_server) = (Vec::new(), Vec::new());
    let data = alloc::vec![7u8; 5000];
    let (mut sent, mut closed) = (false, false);
    for _ in 0..32 {
        if !sent && client.is_connected() && server.is_connected() {
            client.send(&data).expect("client sends");
            server.send(&data).expect("server sends");
            sent = true;
        } else if sent && !closed {
            client.close().expect("client closes");
            server.close().expect("server closes");
            closed = true;
        }
        let to_server = client.take_output();
        let to_client = server.take_output();
        if to_server.is_empty() && to_client.is_empty() && closed {
            break;
        }
        sent_by_client.extend(records(&to_server));
        sent_by_server.extend(records(&to_client));
        server.receive(&to_server, NOW).expect("server");
        client.receive(&to_client, NOW).expect("client");
    }
    let mut buf = alloc::vec![0u8; 6000];
    let (mut to_server, mut to_client) = (0, 0);
    while server.readable() > 0 {
        to_server += server.read(&mut buf);
    }
    while client.readable() > 0 {
        to_client += client.read(&mut buf);
    }
    assert_eq!((to_server, to_client), (5000, 5000), "the data arrives");
    (sent_by_client, sent_by_server)
}

/// The content each record carries at most: in the clear its fragment, and
/// in TLS 1.3 its `TLSInnerPlaintext` less the content type.
fn longest_content(sent: &[(u8, Vec<u8>)]) -> usize {
    sent.iter()
        .map(|(content_type, fragment)| match content_type {
            23 => fragment.len() - TAG - 1,
            _ => fragment.len(),
        })
        .max()
        .expect("records")
}

/// The longest TLS 1.2 record content after the handshake, under AES-GCM.
fn longest_content12(sent: &[(u8, Vec<u8>)]) -> usize {
    sent.iter()
        .filter(|(content_type, _)| *content_type == 23)
        .map(|(_, fragment)| fragment.len() - GCM12_OVERHEAD)
        .max()
        .expect("records")
}

#[test]
fn max_send_fragment_holds_every_record_a_side_sends_its_hello_included() {
    let pair = pair_with(ml_dsa_key(110), |c| c.max_send_fragment(512), |s| s);
    let (client, server) = exchange(pair);
    assert_eq!(client[0].0, 22);
    assert!(
        client.iter().take_while(|(t, _)| *t == 22).count() > 1,
        "the ClientHello goes out in pieces"
    );
    assert_eq!(longest_content(&client), 512);
    assert!(
        longest_content(&server) > 512,
        "the server sends as it would"
    );

    let pair = pair_with(ml_dsa_key(111), |c| c, |s| s.max_send_fragment(1000));
    let (client, server) = exchange(pair);
    assert_eq!(longest_content(&server), 1000);
    assert!(longest_content(&client) > 1000);

    let (client, _) = exchange(pair12_with(|c| c.max_send_fragment(600)));
    assert_eq!(longest_content12(&client), 600);
}

/// A TLS 1.2 pair under AES-128-GCM, its client changed by `client`.
fn pair12_with(
    client: impl FnOnce(crate::ClientConfigBuilder) -> crate::ClientConfigBuilder,
) -> Pair {
    pair_with(
        key_for(GCM12),
        |c| client(c.protocol_versions(TLS12).tls12_cipher_suites(&[GCM12])),
        |s| s.protocol_versions(TLS12).tls12_cipher_suites(&[GCM12]),
    )
}

#[test]
fn max_send_fragment_outside_512_to_2_14_is_refused() {
    let verifier = || super::identity(ml_dsa_key(112), 1).1;
    for (len, ok) in [
        (511u16, false),
        (512, true),
        (16_384, true),
        (16_385, false),
    ] {
        let client = ClientConfig::builder(verifier())
            .max_send_fragment(len)
            .build();
        assert_eq!(client.is_ok(), ok, "client {len}");
        let (certified, _) = super::identity(ml_dsa_key(112), 1);
        let server = ServerConfig::builder(alloc::vec![certified])
            .max_send_fragment(len)
            .build();
        assert_eq!(server.is_ok(), ok, "server {len}");
    }
    for block in [16_384u16, 16_385] {
        let client = ClientConfig::builder(verifier())
            .record_padding(block, 0)
            .build();
        assert_eq!(client.is_ok(), block == 16_384, "padding {block}");
        let client = ClientConfig::builder(verifier())
            .record_padding(0, block)
            .build();
        assert_eq!(client.is_ok(), block == 16_384, "padding {block}");
    }
}

#[test]
fn record_padding_pads_each_protected_record_to_its_block() {
    let pair = pair_with(
        ml_dsa_key(113),
        |c| c.record_padding(512, 100),
        |s| s.record_padding(0, 64),
    );
    let (client, server) = exchange(pair);
    let inner = |sent: &[(u8, Vec<u8>)]| -> Vec<usize> {
        sent.iter()
            .filter(|(content_type, _)| *content_type == 23)
            .map(|(_, fragment)| fragment.len() - TAG)
            .collect()
    };
    // The client's Finished and close_notify pad to 100, its data to 512;
    // the server's flight, tickets and close_notify to 64, its data not.
    let client_inner = inner(&client);
    assert_eq!(client_inner.len(), 3, "{client_inner:?}");
    assert_eq!(client_inner[0] % 100, 0, "Finished: {client_inner:?}");
    assert_eq!(
        client_inner[1], 5120,
        "5,001 bytes to 512s: {client_inner:?}"
    );
    assert_eq!(client_inner[2], 100, "close_notify: {client_inner:?}");
    let server_inner = inner(&server);
    let (data, rest): (Vec<usize>, Vec<usize>) = server_inner.iter().partition(|&&len| len == 5001);
    assert_eq!(data.len(), 1, "the data is not padded: {server_inner:?}");
    assert!(rest.iter().all(|len| len % 64 == 0), "{server_inner:?}");
}

#[test]
fn padding_never_takes_a_record_past_what_may_be_sent() {
    let pair = pair_with(
        ml_dsa_key(114),
        |c| c.record_padding(16_384, 16_384).max_send_fragment(1000),
        |s| s.record_padding(1, 0),
    );
    let (client, _) = exchange(pair);
    let longest = client
        .iter()
        .filter(|(content_type, _)| *content_type == 23)
        .map(|(_, fragment)| fragment.len() - TAG)
        .max();
    assert_eq!(longest, Some(1001), "padded to the send limit and its type");
}

/// A pair whose client offers `max_fragment_length` of `len`.
fn offering(len: u16, seed: u8) -> Pair {
    pair_with(ml_dsa_key(seed), |c| c.max_fragment_length(len), |s| s)
}

#[test]
fn an_agreed_max_fragment_length_holds_both_sides_records_in_tls13() {
    for (len, seed) in [(512u16, 115u8), (1024, 116), (2048, 117), (4096, 118)] {
        let (client, server) = exchange(offering(len, seed));
        let len = usize::from(len);
        assert_eq!(longest_content(&server), len, "the ServerHello on");
        let after_hello = &client[1..];
        assert_eq!(longest_content(after_hello), len, "from the Finished on");
    }
}

#[test]
fn an_agreed_max_fragment_length_holds_both_sides_records_in_tls12() {
    let (client, server) = exchange(pair12_with(|c| c.max_fragment_length(512)));
    assert_eq!(longest_content12(&client), 512);
    assert_eq!(longest_content12(&server), 512);
    let clear = |sent: &[(u8, Vec<u8>)]| {
        sent.iter()
            .filter(|(content_type, _)| *content_type == 22)
            .map(|(_, fragment)| fragment.len())
            .max()
    };
    assert!(clear(&server) <= Some(512), "the server's flight too");
}

#[test]
fn a_server_ignores_max_fragment_length_beside_record_size_limit() {
    let pair = pair_with(
        ml_dsa_key(119),
        |c| c.max_fragment_length(512).record_size_limit(16_385),
        |s| s,
    );
    let (_, server) = exchange(pair);
    assert!(longest_content(&server) > 512);
}

#[test]
fn a_tls12_server_takes_max_fragment_length_beside_record_size_limit() {
    // It answers no record_size_limit, so the fragment length is the only
    // limit either side has.
    let (client, server) = exchange(pair12_with(|c| {
        c.max_fragment_length(512).record_size_limit(16_385)
    }));
    assert_eq!(longest_content12(&client), 512);
    assert_eq!(longest_content12(&server), 512);
}

#[test]
fn a_client_s_max_fragment_length_out_of_range_is_illegal_parameter() {
    for (data, error) in [
        (alloc::vec![0u8], Error::IllegalParameter),
        (alloc::vec![5], Error::IllegalParameter),
        (alloc::vec![], Error::DecodeError),
        (alloc::vec![1, 1], Error::DecodeError),
    ] {
        let (mut client, mut server, _) = connect(offering(512, 120), 1110);
        let hello = rewrite_client_hello(&client.take_output(), |extensions| {
            let at = find(extensions, MAX_FRAGMENT_LENGTH);
            extensions[at].1 = data.clone();
        });
        assert_eq!(server.receive(&hello, NOW), Err(error), "{data:?}");
    }
    assert!(
        ClientConfig::builder(super::identity(ml_dsa_key(120), 1).1)
            .max_fragment_length(8192)
            .build()
            .is_err()
    );
}

#[test]
fn a_server_answering_another_length_is_illegal_parameter() {
    let (mut client, mut server, pair) = connect(offering(512, 121), 1120);
    server.receive(&client.take_output(), NOW).expect("answers");
    let secret = pair.server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
    let flight = rewrite_flight(&server.take_output(), SUITE, &secret, |messages| {
        assert_eq!(messages[0][0], kind::ENCRYPTED_EXTENSIONS);
        let ee = &mut messages[0];
        let at = ee
            .windows(5)
            .position(|window| window == [0, 1, 0, 1, 1])
            .expect("max_fragment_length");
        ee[at + 4] = 2;
    });
    assert_eq!(client.receive(&flight, NOW), Err(Error::IllegalParameter));

    let (mut client, mut server, _) = connect(pair12_with(|c| c.max_fragment_length(512)), 1130);
    server.receive(&client.take_output(), NOW).expect("answers");
    let mut flight = server.take_output();
    let at = flight
        .windows(5)
        .position(|window| window == [0, 1, 0, 1, 1])
        .expect("max_fragment_length");
    flight[at + 4] = 3;
    assert_eq!(client.receive(&flight, NOW), Err(Error::IllegalParameter));
}

#[test]
fn a_max_fragment_length_the_client_did_not_offer_is_refused() {
    let pair = pair_with(ml_dsa_key(122), |c| c, |s| s);
    let (mut client, mut server, pair) = connect(pair, 1140);
    server.receive(&client.take_output(), NOW).expect("answers");
    let secret = pair.server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
    let flight = rewrite_flight(&server.take_output(), SUITE, &secret, |messages| {
        assert_eq!(messages[0][0], kind::ENCRYPTED_EXTENSIONS);
        let mut block = messages[0][6..].to_vec();
        block.extend_from_slice(&[0, 1, 0, 1, 1]);
        let mut body = (block.len() as u16).to_be_bytes().to_vec();
        body.extend(block);
        let mut ee = alloc::vec![kind::ENCRYPTED_EXTENSIONS, 0];
        ee.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ee.extend(body);
        messages[0] = ee;
    });
    assert_eq!(
        client.receive(&flight, NOW),
        Err(Error::UnsolicitedExtension)
    );
}

#[test]
fn a_record_over_the_agreed_length_is_record_overflow() {
    let (mut client, mut server, pair) = connect(offering(512, 123), 1150);
    pump(&mut client, &mut server).expect("handshake");
    let secret = pair.client_log.secret("CLIENT_TRAFFIC_SECRET_0");
    let mut sealer = Sealer::new(
        TrafficSecret::from_bytes(SUITE, &secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    // Padding does not count: 512 bytes of content and 100 of zeros pass.
    for (len, padding, refused) in [(512usize, 100, false), (513, 0, true)] {
        let mut record = Vec::new();
        let _ = sealer
            .seal(
                ContentType::ApplicationData,
                &alloc::vec![1; len],
                padding,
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
fn a_tls12_record_over_the_agreed_length_is_record_overflow() {
    for (len, refused) in [(1024usize, false), (1025, true)] {
        let pair = pair12_with(|c| c.max_fragment_length(1024));
        let (mut client, mut server, pair) = connect(pair, 1160);
        server.receive(&client.take_output(), NOW).expect("hello");
        let server_first = server.take_output();
        client.receive(&server_first, NOW).expect("server flight");
        server
            .receive(&client.take_output(), NOW)
            .expect("client flight");
        client
            .receive(&server.take_output(), NOW)
            .expect("finished");
        assert!(client.is_connected());
        // The server's writer holds to the limit, so the record is sealed
        // here, after a stand-in for the server's Finished at sequence 0.
        let mut sealer = Keys::of(&pair, &server_first, GCM12, false).sealer(false);
        let mut skipped = Vec::new();
        sealer
            .seal(ContentType::Handshake, b"finished", &mut skipped)
            .expect("seals");
        let mut record = Vec::new();
        sealer
            .seal(
                ContentType::ApplicationData,
                &alloc::vec![2; len],
                &mut record,
            )
            .expect("seals");
        let result = client.receive(&record, NOW);
        if refused {
            assert_eq!(result, Err(Error::RecordOverflow), "{len} bytes");
        } else {
            assert_eq!(result, Ok(()), "{len} bytes");
        }
    }
}

#[test]
fn a_tls12_plaintext_record_over_the_agreed_length_is_record_overflow() {
    // An RSA certificate and signature make the flight after the
    // ServerHello longer than one record of the limit.
    const RSA: Tls12CipherSuite = Tls12CipherSuite::EcdheRsaAes128GcmSha256;
    for (len, refused) in [(512usize, false), (513, true)] {
        let pair = pair_with(
            key_for(RSA),
            |c| {
                c.protocol_versions(TLS12)
                    .tls12_cipher_suites(&[RSA])
                    .max_fragment_length(512)
            },
            |s| s.protocol_versions(TLS12).tls12_cipher_suites(&[RSA]),
        );
        let (mut client, mut server, _) = connect(pair, 1170);
        server.receive(&client.take_output(), NOW).expect("hello");
        let handshake: Vec<u8> = records(&server.take_output())
            .into_iter()
            .flat_map(|(content_type, fragment)| {
                assert_eq!(content_type, 22);
                fragment
            })
            .collect();
        // The ServerHello in a record of its own, which sets the limit,
        // then the rest of the flight in records of `len` bytes.
        assert_eq!(handshake[0], kind::SERVER_HELLO);
        let hello_len = 4 + usize::from(u16::from_be_bytes([handshake[2], handshake[3]]));
        let (hello, rest) = handshake.split_at(hello_len);
        assert!(
            rest.len() > len,
            "{} bytes after the ServerHello",
            rest.len()
        );
        let mut flight = record(22, hello);
        for piece in rest.chunks(len) {
            flight.extend(record(22, piece));
        }
        let result = client.receive(&flight, NOW);
        if refused {
            assert_eq!(result, Err(Error::RecordOverflow), "{len} bytes");
        } else {
            assert_eq!(result, Ok(()), "{len} bytes");
        }
    }
}

#[test]
fn a_resumed_tls12_session_keeps_the_agreed_max_fragment_length() {
    let store = alloc::sync::Arc::new(crate::MemorySessionStore::new(4));
    let client_store = alloc::sync::Arc::clone(&store);
    let mut pair = pair_with(
        key_for(GCM12),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[GCM12])
                .max_fragment_length(512)
                .server_name("localhost")
                .session_store(client_store)
        },
        |s| {
            s.protocol_versions(TLS12)
                .tls12_cipher_suites(&[GCM12])
                .ticket_key(crate::TicketKey::new([3; 16], &[4; 32]))
        },
    );
    for (seed, resumed) in [(1180, false), (1182, true)] {
        let (mut client, mut server, back) = connect(pair, seed);
        pair = back;
        pump(&mut client, &mut server).expect("handshake");
        assert_eq!(server.is_resumed(), resumed);
        server.send(&[7; 5000]).expect("server sends");
        client.send(&[7; 5000]).expect("client sends");
        let (from_server, from_client) = (server.take_output(), client.take_output());
        assert_eq!(longest_content12(&records(&from_server)), 512, "{resumed}");
        assert_eq!(longest_content12(&records(&from_client)), 512, "{resumed}");
    }
}
