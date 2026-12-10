//! TLS 1.2 refusals: a peer built from this crate's own codec sends a
//! broken message or record, and the other side refuses it with the right
//! error and alert, or, for renegotiation, answers with a warning and goes
//! on. Plaintext messages are rewritten in place; protected records are
//! opened and sealed again under the keys of the session's key log.

use alloc::vec::Vec;

use oxi_ssl_symm::Aes;

use super::refusals::{record, records, rewrite_client_hello, rewrite_server_hello};
use super::tls12::{BOTH, TLS12, carry, key_for};
use super::{NOW, Pair, connect, p256_key, pair_with, pump, rsa_key};
use crate::extension::{
    EC_POINT_FORMATS, ENCRYPT_THEN_MAC, EXTENDED_MASTER_SECRET, RENEGOTIATION_INFO,
};
use crate::message::kind;
use crate::tls12::cbc::{self, MacKey};
use crate::tls12::prf::MasterSecret;
use crate::tls12::record::{Opener12, Sealer12};
use crate::tls12::suite::RecordCipher;
use crate::{
    AlertDescription, AlertLevel, ClientConfig, Connection, ContentType, Error, NamedGroup,
    Tls12CipherSuite,
};

pub(crate) const GCM: Tls12CipherSuite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
const CBC: Tls12CipherSuite = Tls12CipherSuite::EcdheEcdsaAes128CbcSha256;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The keys of one TLS 1.2 session, from its key log line and its
/// ServerHello.
pub(crate) struct Keys {
    suite: Tls12CipherSuite,
    master: MasterSecret,
    client_random: [u8; 32],
    server_random: [u8; 32],
    encrypt_then_mac: bool,
}

impl Keys {
    pub(crate) fn of(
        pair: &Pair,
        server_flight: &[u8],
        suite: Tls12CipherSuite,
        etm: bool,
    ) -> Self {
        let line = pair.client_log.sorted().pop().expect("CLIENT_RANDOM");
        let fields: Vec<&str> = line.split(' ').collect();
        assert_eq!(fields[0], "CLIENT_RANDOM");
        let server_hello = &records(server_flight)[0].1;
        Self {
            suite,
            master: MasterSecret::from_bytes(suite, &unhex(fields[2])),
            client_random: unhex(fields[1]).try_into().expect("32 bytes"),
            server_random: server_hello[6..38].try_into().expect("32 bytes"),
            encrypt_then_mac: etm,
        }
    }

    /// A sealer of records written by the client (`client`) or the
    /// server, from sequence number 0.
    pub(crate) fn sealer(&self, client: bool) -> Sealer12 {
        let block = self
            .master
            .key_block(self.suite, &self.client_random, &self.server_random)
            .expect("key block");
        Sealer12::new(
            self.suite,
            block.direction(client),
            self.encrypt_then_mac,
            &[7; 16],
        )
        .expect("sealer")
    }

    fn opener(&self, client: bool) -> Opener12 {
        let block = self
            .master
            .key_block(self.suite, &self.client_random, &self.server_random)
            .expect("key block");
        Opener12::new(self.suite, block.direction(client), self.encrypt_then_mac).expect("opener")
    }
}

/// The handshake's flights, kept: the client's first and second, and the
/// server's first and second.
struct Flights {
    server_first: Vec<u8>,
    client_second: Vec<u8>,
    server_second: Vec<u8>,
}

/// Runs a handshake between `client` and `server` and keeps its flights.
fn run(client: &mut Connection, server: &mut Connection) -> Flights {
    server.receive(&client.take_output(), NOW).expect("hello");
    let server_first = server.take_output();
    client.receive(&server_first, NOW).expect("server flight");
    let client_second = client.take_output();
    server.receive(&client_second, NOW).expect("client flight");
    let server_second = server.take_output();
    client
        .receive(&server_second, NOW)
        .expect("server Finished");
    assert!(client.is_connected() && server.is_connected());
    Flights {
        server_first,
        client_second,
        server_second,
    }
}

/// The last alert in `bytes`, in the clear or opened by `opener` after
/// `skip` earlier records it protected.
pub(crate) fn alert(bytes: &[u8], opener: Option<&mut Opener12>) -> (AlertLevel, AlertDescription) {
    let (content_type, mut fragment) = records(bytes).pop().expect("an alert record");
    assert_eq!(content_type, 21, "an alert");
    let content = match opener {
        Some(opener) => {
            let range = opener
                .open(ContentType::Alert.code(), &mut fragment)
                .expect("opens");
            fragment[range].to_vec()
        }
        None => fragment,
    };
    (
        AlertLevel::from_code(content[0]),
        AlertDescription::from_code(content[1]),
    )
}

/// Sends a rewritten first server flight to a fresh client, and returns
/// the client's error and alert.
pub(crate) fn client_refuses(
    pair: Pair,
    change: impl FnOnce(&[u8]) -> Vec<u8>,
) -> (Error, AlertDescription) {
    let (mut client, mut server, _) = connect(pair, 90);
    server.receive(&client.take_output(), NOW).expect("hello");
    let flight = change(&server.take_output());
    let error = client.receive(&flight, NOW).expect_err("refused");
    (error, alert(&client.take_output(), None).1)
}

/// Rewrites the message of the record at `index` of `flight`.
pub(crate) fn rewrite_record(
    flight: &[u8],
    index: usize,
    change: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut all = records(flight);
    change(&mut all[index].1);
    all.iter()
        .flat_map(|(content_type, fragment)| record(*content_type, fragment))
        .collect()
}

pub(crate) fn drop_record(flight: &[u8], index: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for (at, (content_type, fragment)) in records(flight).into_iter().enumerate() {
        if at != index {
            out.extend(record(content_type, &fragment));
        }
    }
    out
}

pub(crate) fn insert_record(flight: &[u8], index: usize, inserted: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (at, (content_type, fragment)) in records(flight).into_iter().enumerate() {
        if at == index {
            out.extend_from_slice(inserted);
        }
        out.extend(record(content_type, &fragment));
    }
    out
}

pub(crate) fn pair_of(suite: Tls12CipherSuite) -> Pair {
    pair_with(
        key_for(suite),
        |c| c.protocol_versions(TLS12).tls12_cipher_suites(&[suite]),
        |s| s.protocol_versions(TLS12),
    )
}

#[test]
fn a_flipped_server_finished_byte_is_decrypt_error() {
    let pair = pair_of(GCM);
    let (mut client, mut server, pair) = connect(pair, 91);
    server.receive(&client.take_output(), NOW).expect("hello");
    let server_first = server.take_output();
    client.receive(&server_first, NOW).expect("server flight");
    let client_second = client.take_output();
    server.receive(&client_second, NOW).expect("client flight");
    let server_second = server.take_output();
    let keys = Keys::of(&pair, &server_first, GCM, false);
    let mut opener = keys.opener(false);
    let mut sealer = keys.sealer(false);
    let broken = rewrite_record(&server_second, 1, |fragment| {
        let range = opener
            .open(ContentType::Handshake.code(), fragment)
            .expect("opens");
        let mut finished = fragment[range].to_vec();
        finished[4] ^= 1;
        let mut sealed = Vec::new();
        sealer
            .seal(ContentType::Handshake, &finished, &mut sealed)
            .expect("seals");
        *fragment = sealed[5..].to_vec();
    });
    let error = client.receive(&broken, NOW).expect_err("refused");
    assert_eq!(error, Error::BadFinished);
    // The client's alert follows its own Finished, sequence number 0.
    let mut client_opener = keys.opener(true);
    let finished = records(&client_second).pop().expect("Finished").1;
    let mut finished = finished;
    client_opener
        .open(ContentType::Handshake.code(), &mut finished)
        .expect("the client's Finished");
    assert_eq!(
        alert(&client.take_output(), Some(&mut client_opener)),
        (AlertLevel::Fatal, AlertDescription::DecryptError)
    );
}

#[test]
fn a_flipped_client_finished_byte_is_decrypt_error() {
    let pair = pair_of(CBC);
    let (mut client, mut server, pair) = connect(pair, 92);
    server.receive(&client.take_output(), NOW).expect("hello");
    let server_first = server.take_output();
    client.receive(&server_first, NOW).expect("server flight");
    let client_second = client.take_output();
    let keys = Keys::of(&pair, &server_first, CBC, true);
    let mut opener = keys.opener(true);
    let mut sealer = keys.sealer(true);
    let last = records(&client_second).len() - 1;
    let broken = rewrite_record(&client_second, last, |fragment| {
        let range = opener
            .open(ContentType::Handshake.code(), fragment)
            .expect("opens");
        let mut finished = fragment[range].to_vec();
        finished[15] ^= 0x80;
        let mut sealed = Vec::new();
        sealer
            .seal(ContentType::Handshake, &finished, &mut sealed)
            .expect("seals");
        *fragment = sealed[5..].to_vec();
    });
    assert_eq!(
        server.receive(&broken, NOW).expect_err("refused"),
        Error::BadFinished
    );
    // The server has not sent its change_cipher_spec: its alert is clear.
    assert_eq!(
        alert(&server.take_output(), None),
        (AlertLevel::Fatal, AlertDescription::DecryptError)
    );
}

#[test]
fn a_bad_server_key_exchange_signature_is_decrypt_error() {
    for suite in [GCM, Tls12CipherSuite::EcdheRsaAes128GcmSha256] {
        let refused = client_refuses(pair_of(suite), |flight| {
            rewrite_record(flight, 2, |message| {
                let last = message.len() - 1;
                message[last] ^= 1;
            })
        });
        assert_eq!(
            refused,
            (Error::BadSignature, AlertDescription::DecryptError),
            "{suite:?}"
        );
    }
}

#[test]
fn an_unoffered_suite_group_or_scheme_is_illegal_parameter() {
    let refused = client_refuses(pair_of(GCM), |flight| {
        rewrite_server_hello(flight, |hello| {
            hello.suite = Tls12CipherSuite::EcdheEcdsaAes256GcmSha384.code();
        })
    });
    assert_eq!(
        refused,
        (
            Error::UnofferedCipherSuite,
            AlertDescription::IllegalParameter
        )
    );
    // A pending suite, DHE-RSA-AES128-GCM-SHA256, is never taken.
    let refused = client_refuses(pair_of(GCM), |flight| {
        rewrite_server_hello(flight, |hello| hello.suite = 0x009e)
    });
    assert_eq!(
        refused,
        (
            Error::UnofferedCipherSuite,
            AlertDescription::IllegalParameter
        )
    );
    let pair = pair_with(
        p256_key(93),
        |c| {
            c.protocol_versions(TLS12)
                .groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
        },
        |s| s,
    );
    let refused = client_refuses(pair, |flight| {
        rewrite_record(flight, 2, |message| {
            // ServerECDHParams: curve type, then the group, at 4.
            message[5..7].copy_from_slice(&NamedGroup::X448.code().to_be_bytes());
        })
    });
    assert_eq!(
        refused,
        (Error::UnofferedGroup, AlertDescription::IllegalParameter)
    );
    let refused = client_refuses(pair_of(GCM), |flight| {
        rewrite_record(flight, 2, |message| {
            let point_len = usize::from(message[7]);
            let at = 8 + point_len;
            message[at..at + 2].copy_from_slice(&0x0201u16.to_be_bytes());
        })
    });
    assert_eq!(
        refused,
        (
            Error::UnofferedSignatureScheme,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn renegotiation_info_is_required_empty_both_ways() {
    for change in [
        |hello: &mut super::refusals::ServerHelloParts| {
            hello
                .extensions
                .retain(|(code, _)| *code != RENEGOTIATION_INFO);
        },
        |hello: &mut super::refusals::ServerHelloParts| {
            for (code, data) in &mut hello.extensions {
                if *code == RENEGOTIATION_INFO {
                    *data = alloc::vec![1, 9];
                }
            }
        },
    ] {
        let refused = client_refuses(pair_of(GCM), |flight| rewrite_server_hello(flight, change));
        assert_eq!(
            refused,
            (
                Error::InsecureRenegotiation,
                AlertDescription::HandshakeFailure
            )
        );
    }
    let (mut client, mut server, _) = connect(pair_of(GCM), 94);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        for (code, data) in extensions.iter_mut() {
            if *code == RENEGOTIATION_INFO {
                *data = alloc::vec![1, 9];
            }
        }
    });
    assert_eq!(
        server.receive(&hello, NOW).expect_err("refused"),
        Error::InsecureRenegotiation
    );
    assert_eq!(
        alert(&server.take_output(), None).1,
        AlertDescription::HandshakeFailure
    );
    // A client with neither the extension nor the signaling suite is a
    // legacy client, which a server still serves, without the extension.
    let (mut client, mut server, _) = connect(pair_of(GCM), 95);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        extensions.retain(|(code, _)| *code != RENEGOTIATION_INFO);
    });
    server.receive(&hello, NOW).expect("served");
    let flight = records(&server.take_output());
    let server_hello =
        crate::message::ServerHello::decode(&flight[0].1[4..]).expect("a ServerHello");
    assert!(
        !server_hello
            .extensions
            .expect("extensions")
            .contains(RENEGOTIATION_INFO)
    );
}

#[test]
fn renegotiation_is_refused_with_a_warning_and_the_connection_goes_on() {
    let pair = pair_of(GCM);
    let (mut client, mut server, pair) = connect(pair, 96);
    let flights = run(&mut client, &mut server);
    let keys = Keys::of(&pair, &flights.server_first, GCM, false);
    // A HelloRequest from the server, after its Finished at sequence 0.
    let mut server_sealer = keys.sealer(false);
    let mut out = Vec::new();
    server_sealer
        .seal(ContentType::Handshake, &[9; 16], &mut Vec::new())
        .expect("skips sequence number 0");
    server_sealer
        .seal(
            ContentType::Handshake,
            &[kind::HELLO_REQUEST, 0, 0, 0],
            &mut out,
        )
        .expect("seals");
    client.receive(&out, NOW).expect("passed over");
    assert!(client.is_connected());
    let mut client_opener = keys.opener(true);
    let mut finished = records(&flights.client_second).pop().expect("Finished").1;
    client_opener
        .open(ContentType::Handshake.code(), &mut finished)
        .expect("the client's Finished");
    assert_eq!(
        alert(&client.take_output(), Some(&mut client_opener)),
        (AlertLevel::Warning, AlertDescription::NoRenegotiation)
    );
    // A ClientHello from the client after its Finished.
    let mut client_sealer = keys.sealer(true);
    client_sealer
        .seal(ContentType::Handshake, &[9; 16], &mut Vec::new())
        .expect("skips sequence number 0");
    let mut hello = Vec::new();
    client_sealer
        .seal(
            ContentType::Handshake,
            &[kind::CLIENT_HELLO, 0, 0, 2, 3, 3],
            &mut hello,
        )
        .expect("seals");
    server.receive(&hello, NOW).expect("passed over");
    assert!(server.is_connected());
    let mut server_opener = keys.opener(false);
    let mut finished = records(&flights.server_second).pop().expect("Finished").1;
    server_opener
        .open(ContentType::Handshake.code(), &mut finished)
        .expect("the server's Finished");
    assert_eq!(
        alert(&server.take_output(), Some(&mut server_opener)),
        (AlertLevel::Warning, AlertDescription::NoRenegotiation)
    );
    // A HelloRequest to a server, and a ClientHello to a client, are
    // unexpected.
    let mut out = Vec::new();
    client_sealer
        .seal(
            ContentType::Handshake,
            &[kind::HELLO_REQUEST, 0, 0, 0],
            &mut out,
        )
        .expect("seals");
    assert_eq!(
        server.receive(&out, NOW).expect_err("refused"),
        Error::UnexpectedMessage
    );
}

#[test]
fn a_run_of_warning_alerts_is_refused_and_a_few_are_passed_over() {
    let pair = pair_of(GCM);
    let (mut client, mut server, pair) = connect(pair, 97);
    let flights = run(&mut client, &mut server);
    let keys = Keys::of(&pair, &flights.server_first, GCM, false);
    let mut sealer = keys.sealer(false);
    sealer
        .seal(ContentType::Handshake, &[9; 16], &mut Vec::new())
        .expect("skips sequence number 0");
    // Both oracles pass over four warnings in a row, user_canceled among
    // them, and refuse the fifth.
    let mut warnings = Vec::new();
    for description in [112, 90, 112, 90] {
        sealer
            .seal(ContentType::Alert, &[1, description], &mut warnings)
            .expect("seals");
    }
    client.receive(&warnings, NOW).expect("four passed over");
    // Another record starts the count again.
    let mut again = Vec::new();
    sealer
        .seal(ContentType::ApplicationData, b"data", &mut again)
        .expect("seals");
    for _ in 0..4 {
        sealer
            .seal(ContentType::Alert, &[1, 112], &mut again)
            .expect("seals");
    }
    client.receive(&again, NOW).expect("four more passed over");
    let mut more = Vec::new();
    sealer
        .seal(ContentType::ApplicationData, b"data", &mut more)
        .expect("seals");
    for _ in 0..5 {
        sealer
            .seal(ContentType::Alert, &[1, 90], &mut more)
            .expect("seals");
    }
    assert_eq!(
        client.receive(&more, NOW).expect_err("the fifth refused"),
        Error::UnexpectedMessage
    );
    // A fatal alert ends the connection at once, user_canceled too (RFC
    // 5246 §7.2), as both oracles end it.
    for (seed, description) in [
        (98, AlertDescription::UnrecognizedName),
        (99, AlertDescription::UserCanceled),
    ] {
        let (mut client, mut server, pair) = connect(pair_of(GCM), seed);
        let flights = run(&mut client, &mut server);
        let keys = Keys::of(&pair, &flights.server_first, GCM, false);
        let mut sealer = keys.sealer(false);
        sealer
            .seal(ContentType::Handshake, &[9; 16], &mut Vec::new())
            .expect("skips sequence number 0");
        let mut fatal = Vec::new();
        sealer
            .seal(ContentType::Alert, &[2, description.code()], &mut fatal)
            .expect("seals");
        assert_eq!(
            client.receive(&fatal, NOW).expect_err("fatal"),
            Error::PeerAlert(description)
        );
    }
}

#[test]
fn change_cipher_spec_out_of_place_is_unexpected_message() {
    let ccs = record(20, &[1]);
    // Injected right after the ServerHello: the keys it would switch to do
    // not exist yet (CVE-2014-0224).
    let refused = client_refuses(pair_of(GCM), |flight| insert_record(flight, 1, &ccs));
    assert_eq!(
        refused,
        (
            Error::UnexpectedMessage,
            AlertDescription::UnexpectedMessage
        )
    );
    // Before the server's flight ends.
    let refused = client_refuses(pair_of(GCM), |flight| insert_record(flight, 3, &ccs));
    assert_eq!(refused.0, Error::UnexpectedMessage);
    // A client's change_cipher_spec before its ClientKeyExchange, and one
    // that is not the byte 1.
    for (index, bad) in [(0usize, ccs.clone()), (1, record(20, &[2]))] {
        let (mut client, mut server, _) = connect(pair_of(GCM), 99);
        server.receive(&client.take_output(), NOW).expect("hello");
        client
            .receive(&server.take_output(), NOW)
            .expect("server flight");
        let flight = client.take_output();
        let changed = if index == 0 {
            insert_record(&flight, 0, &bad)
        } else {
            rewrite_record(&flight, 1, |fragment| *fragment = alloc::vec![2])
        };
        let error = server.receive(&changed, NOW).expect_err("refused");
        let expected = if index == 0 {
            Error::UnexpectedMessage
        } else {
            Error::InvalidChangeCipherSpec
        };
        assert_eq!(error, expected, "{index}");
        assert_eq!(
            alert(&server.take_output(), None).1,
            AlertDescription::UnexpectedMessage
        );
    }
    // After the handshake every record is opened before its type is looked
    // at, as both oracles open one: one in the clear does not open.
    let (mut client, mut server, _) = connect(pair_of(GCM), 100);
    run(&mut client, &mut server);
    assert_eq!(
        client.receive(&ccs, NOW).expect_err("refused"),
        Error::BadRecordMac
    );
    // A Finished in the clear, without change_cipher_spec.
    let (mut client, mut server, _) = connect(pair_of(GCM), 101);
    server.receive(&client.take_output(), NOW).expect("hello");
    client
        .receive(&server.take_output(), NOW)
        .expect("server flight");
    let flight = client.take_output();
    let without = drop_record(&flight, 1);
    assert_eq!(
        server.receive(&without, NOW).expect_err("refused"),
        Error::UnexpectedMessage
    );
}

#[test]
fn messages_out_of_order_or_missing_are_unexpected_message() {
    // No ServerKeyExchange.
    let refused = client_refuses(pair_of(GCM), |flight| drop_record(flight, 2));
    assert_eq!(
        refused,
        (
            Error::UnexpectedMessage,
            AlertDescription::UnexpectedMessage
        )
    );
    // No Certificate.
    let refused = client_refuses(pair_of(GCM), |flight| drop_record(flight, 1));
    assert_eq!(refused.0, Error::UnexpectedMessage);
    // Application data before the handshake ends.
    let refused = client_refuses(pair_of(GCM), |flight| {
        insert_record(flight, 3, &record(23, b"early"))
    });
    assert_eq!(refused.0, Error::UnexpectedRecord);
    // A HelloRequest in the handshake is passed over (RFC 5246 §7.4.1.1).
    let (mut client, mut server, _) = connect(pair_of(GCM), 102);
    server.receive(&client.take_output(), NOW).expect("hello");
    let flight = insert_record(
        &server.take_output(),
        3,
        &record(22, &[kind::HELLO_REQUEST, 0, 0, 0]),
    );
    client.receive(&flight, NOW).expect("passed over");
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected());
}

#[test]
fn server_hello_extensions_must_fit_the_offer_and_the_suite() {
    // encrypt_then_mac with an AEAD suite (RFC 7366 §3).
    let refused = client_refuses(pair_of(GCM), |flight| {
        rewrite_server_hello(flight, |hello| {
            hello.extensions.push((ENCRYPT_THEN_MAC, Vec::new()));
        })
    });
    assert_eq!(
        refused,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
    // extended_master_secret the client did not offer.
    let pair = pair_with(
        key_for(GCM),
        |c| c.protocol_versions(TLS12).extended_master_secret(false),
        |s| s,
    );
    let refused = client_refuses(pair, |flight| {
        rewrite_server_hello(flight, |hello| {
            hello.extensions.push((EXTENDED_MASTER_SECRET, Vec::new()));
        })
    });
    assert_eq!(
        refused,
        (
            Error::UnsolicitedExtension,
            AlertDescription::UnsupportedExtension
        )
    );
    // Point formats without the uncompressed one.
    let refused = client_refuses(pair_of(GCM), |flight| {
        rewrite_server_hello(flight, |hello| {
            for (code, data) in &mut hello.extensions {
                if *code == EC_POINT_FORMATS {
                    *data = alloc::vec![1, 1];
                }
            }
        })
    });
    assert_eq!(refused.0, Error::IllegalParameter);
    // A session id echoed back, which would resume a session the client
    // did not offer.
    let pair = pair_with(
        key_for(GCM),
        |c| c.protocol_versions(BOTH),
        |s| s.protocol_versions(TLS12),
    );
    let (mut client, mut server, _) = connect(pair, 103);
    let hello = client.take_output();
    let offered = crate::message::ClientHello::decode(&records(&hello)[0].1[4..])
        .expect("a ClientHello")
        .session_id
        .to_vec();
    assert_eq!(offered.len(), 32);
    server.receive(&hello, NOW).expect("hello");
    let flight = rewrite_server_hello(&server.take_output(), |hello| {
        hello.session_id = offered;
    });
    assert_eq!(
        client.receive(&flight, NOW).expect_err("refused"),
        Error::IllegalParameter
    );
}

#[test]
fn a_tls_1_2_server_hello_with_the_sentinel_is_refused_by_a_client_of_tls_1_3() {
    let pair = pair_with(
        key_for(GCM),
        |c| c.protocol_versions(BOTH),
        |s| s.protocol_versions(TLS12),
    );
    let refused = client_refuses(pair, |flight| {
        rewrite_server_hello(flight, |hello| {
            hello.random[24..].copy_from_slice(b"DOWNGRD\x01");
        })
    });
    assert_eq!(
        refused,
        (Error::Downgrade, AlertDescription::IllegalParameter)
    );
}

#[test]
fn fallback_scsv_below_the_servers_version_is_inappropriate_fallback() {
    for (server_versions, refused) in [(BOTH, true), (TLS12, false)] {
        let pair = pair_with(
            key_for(GCM),
            |c| c.protocol_versions(TLS12),
            |s| s.protocol_versions(server_versions),
        );
        let (mut client, mut server, _) = connect(pair, 104);
        let hello = super::refusals::rewrite_client_hello_parts(&client.take_output(), |parts| {
            parts.suites.push(crate::tls12::FALLBACK_SCSV);
        });
        let result = server.receive(&hello, NOW);
        if refused {
            assert_eq!(result, Err(Error::InappropriateFallback));
            assert_eq!(
                alert(&server.take_output(), None).1,
                AlertDescription::InappropriateFallback
            );
        } else {
            assert_eq!(result, Ok(()));
        }
    }
}

#[test]
fn a_certificate_of_the_wrong_kind_is_unsupported_certificate() {
    // The server's RSA certificate for an ECDSA suite.
    let pair = pair_with(
        rsa_key(2048),
        |c| c.protocol_versions(TLS12),
        |s| s.tls12_cipher_suites(&[Tls12CipherSuite::EcdheRsaAes128GcmSha256]),
    );
    let refused = client_refuses(pair, |flight| {
        rewrite_server_hello(flight, |hello| hello.suite = GCM.code())
    });
    assert_eq!(
        refused,
        (
            Error::UnsupportedCertificate,
            AlertDescription::UnsupportedCertificate
        )
    );
}

#[test]
fn a_hello_without_null_compression_is_refused() {
    let (mut client, mut server, _) = connect(pair_of(GCM), 105);
    let hello = super::refusals::rewrite_client_hello_parts(&client.take_output(), |parts| {
        parts.compression = alloc::vec![1];
    });
    assert_eq!(
        server.receive(&hello, NOW).expect_err("refused"),
        Error::InvalidLegacyField
    );
}

/// A MAC-then-encrypt record under `keys`, written by the client at
/// `sequence`: `content`, its MAC, and `padding` + 1 bytes of padding,
/// which `change` may break before encryption.
fn cbc_record(
    keys: &Keys,
    sequence: u64,
    content: &[u8],
    padding: u8,
    change: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let RecordCipher::AesCbc { mac, .. } = keys.suite.record_cipher() else {
        panic!("a CBC suite");
    };
    let block = keys
        .master
        .key_block(keys.suite, &keys.client_random, &keys.server_random)
        .expect("key block");
    let direction = block.direction(true);
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&sequence.to_be_bytes());
    header[8..11].copy_from_slice(&[23, 3, 3]);
    header[11..].copy_from_slice(&(content.len() as u16).to_be_bytes());
    let mut mac_key = MacKey::new(mac, direction.mac_key);
    let mut tag = alloc::vec![0u8; mac_key.len()];
    mac_key.mac(&[&header, content], &mut tag);
    let mut plain = content.to_vec();
    plain.extend_from_slice(&tag);
    plain.extend(core::iter::repeat_n(padding, usize::from(padding) + 1));
    change(&mut plain);
    assert!(plain.len().is_multiple_of(16), "whole blocks");
    let iv = [0x11u8; 16];
    cbc::encrypt(&Aes::new(direction.key).expect("key"), &iv, &mut plain);
    let mut fragment = iv.to_vec();
    fragment.extend(plain);
    record(23, &fragment)
}

/// Content that, with a 32-byte MAC and `padding` + 1 bytes of padding,
/// fills whole blocks.
fn content_for(padding: u8) -> Vec<u8> {
    let used = 32 + usize::from(padding) + 1;
    let len = (16 - used % 16) % 16 + 16;
    (0..len).map(|i| i as u8).collect()
}

/// A connection over `suite`, a CBC suite, with MAC then encrypt, and its
/// keys.
fn cbc_session(suite: Tls12CipherSuite, seed: u64) -> (Connection, Keys) {
    let pair = pair_with(
        key_for(suite),
        |c| {
            c.protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .encrypt_then_mac(false)
        },
        |s| s,
    );
    let (mut client, mut server, pair) = connect(pair, seed);
    let flights = run(&mut client, &mut server);
    let keys = Keys::of(&pair, &flights.server_first, suite, false);
    (server, keys)
}

#[test]
fn every_cbc_padding_length_opens() {
    let (mut server, keys) = cbc_session(CBC, 106);
    for padding in 0..=255u8 {
        let content = content_for(padding);
        let record = cbc_record(&keys, 1 + u64::from(padding), &content, padding, |_| {});
        server.receive(&record, NOW).expect("opens");
        let mut read = alloc::vec![0u8; content.len()];
        assert_eq!(server.read(&mut read), content.len(), "{padding}");
        assert_eq!(read, content, "{padding}");
    }
}

/// What a broken CBC record is, its padding length, and how its
/// plaintext is broken.
type BrokenRecord = (&'static str, u8, fn(&mut Vec<u8>));

#[test]
fn a_cbc_record_with_bad_padding_a_bad_mac_or_no_room_is_bad_record_mac() {
    let cases: [BrokenRecord; 7] = [
        ("first padding byte", 15, |plain| {
            let at = plain.len() - 16;
            plain[at] ^= 1;
        }),
        ("last padding byte before the length", 1, |plain| {
            let at = plain.len() - 2;
            plain[at] ^= 1;
        }),
        ("padding of 255, one byte wrong", 255, |plain| {
            let at = plain.len() - 200;
            plain[at] ^= 0x40;
        }),
        ("MAC byte", 0, |plain| plain[40] ^= 1),
        ("MAC of a long padding", 128, |plain| plain[47] ^= 1),
        ("content byte", 7, |plain| plain[0] ^= 1),
        ("padding longer than the record", 0, |plain| {
            let last = plain.len() - 1;
            plain[last] = 200;
        }),
    ];
    for (index, (what, padding, change)) in cases.into_iter().enumerate() {
        let (mut server, keys) = cbc_session(CBC, 107 + index as u64);
        let content = content_for(padding);
        let record = cbc_record(&keys, 1, &content, padding, change);
        assert_eq!(
            server.receive(&record, NOW).expect_err(what),
            Error::BadRecordMac,
            "{what}"
        );
    }
}

#[test]
fn a_mac_then_encrypt_record_of_the_iv_and_a_mac_alone_is_bad_record_mac() {
    // No room for a padding byte: any peer can send one, as the MAC is
    // checked after decrypting, under SHA-256's MAC of 32 bytes and
    // SHA-384's of 48.
    for (suite, mac_len) in [(CBC, 32), (Tls12CipherSuite::EcdheEcdsaAes256CbcSha384, 48)] {
        let (mut server, _) = cbc_session(suite, 145);
        let fragment = alloc::vec![0x22u8; 16 + mac_len];
        assert_eq!(
            server
                .receive(&record(23, &fragment), NOW)
                .expect_err("refused"),
            Error::BadRecordMac,
            "{suite:?}"
        );
    }
}

#[test]
fn encrypt_then_mac_refuses_a_bad_mac_before_decrypting() {
    let pair = pair_of(CBC);
    let (mut client, mut server, _) = connect(pair, 120);
    run(&mut client, &mut server);
    assert!(server.encrypt_then_mac());
    client.send(b"some data").expect("sends");
    let mut sent = client.take_output();
    let last = sent.len() - 1;
    sent[last] ^= 1;
    assert_eq!(
        server.receive(&sent, NOW).expect_err("refused"),
        Error::BadRecordMac
    );
    // A record too short to hold an IV, a block, and the MAC.
    let (mut client, mut server, _) = connect(pair_of(CBC), 121);
    run(&mut client, &mut server);
    assert_eq!(
        server
            .receive(&record(23, &[0; 16 + 32]), NOW)
            .expect_err("refused"),
        Error::BadRecordMac
    );
    let _ = carry;
}

/// An AES-128-GCM record of `content_type` written by the client at
/// `sequence`, sealed directly by the AEAD, so it may hold what a sealer
/// refuses.
fn raw_gcm_record(keys: &Keys, sequence: u64, content_type: u8, content: &[u8]) -> Vec<u8> {
    use oxi_ssl_symm::Aead;
    let block = keys
        .master
        .key_block(GCM, &keys.client_random, &keys.server_random)
        .expect("key block");
    let direction = block.direction(true);
    let aead = oxi_ssl_symm::Aes128Gcm::new(direction.key.try_into().expect("16 bytes"));
    let mut content = content.to_vec();
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(direction.iv);
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    let mut aad = sequence.to_be_bytes().to_vec();
    aad.extend([content_type, 3, 3]);
    aad.extend((content.len() as u16).to_be_bytes());
    let tag = aead
        .seal_in_place_detached(&nonce, &aad, &mut content)
        .expect("seals");
    let mut fragment = sequence.to_be_bytes().to_vec();
    fragment.extend(content);
    fragment.extend_from_slice(tag.as_bytes());
    record(content_type, &fragment)
}

/// A finished TLS 1.2 session under AES-128-GCM: the server and the keys.
fn gcm_session(seed: u64) -> (Connection, Keys) {
    let (mut client, mut server, pair) = connect(pair_of(GCM), seed);
    let flights = run(&mut client, &mut server);
    let keys = Keys::of(&pair, &flights.server_first, GCM, false);
    (server, keys)
}

#[test]
fn a_record_over_2_14_bytes_of_plaintext_is_record_overflow() {
    let (mut server, keys) = gcm_session(122);
    let record = raw_gcm_record(&keys, 1, 23, &[0x61; (1 << 14) + 1]);
    assert_eq!(
        server.receive(&record, NOW).expect_err("refused"),
        Error::RecordOverflow
    );
}

#[test]
fn an_empty_protected_handshake_or_alert_record_is_refused() {
    for content_type in [22u8, 21] {
        let (mut server, keys) = gcm_session(141);
        let record = raw_gcm_record(&keys, 1, content_type, &[]);
        assert_eq!(
            server.receive(&record, NOW).expect_err("refused"),
            Error::EmptyRecord,
            "{content_type}"
        );
    }
    // Empty application data is a record like any other.
    let (mut server, keys) = gcm_session(142);
    server
        .receive(&raw_gcm_record(&keys, 1, 23, &[]), NOW)
        .expect("taken");
}

#[test]
fn a_cbc_record_that_is_not_whole_blocks_is_refused_whatever_it_holds() {
    // A plaintext of content and its MAC alone, in whole blocks, with one
    // more byte after the ciphertext: read as padding of length 0, it would
    // make the record's MAC check out.
    let (mut server, keys) = cbc_session(CBC, 143);
    let RecordCipher::AesCbc { mac, .. } = CBC.record_cipher() else {
        panic!("CBC");
    };
    let block = keys
        .master
        .key_block(CBC, &keys.client_random, &keys.server_random)
        .expect("key block");
    let direction = block.direction(true);
    let content = [0x42u8; 32];
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&1u64.to_be_bytes());
    header[8..11].copy_from_slice(&[23, 3, 3]);
    header[11..].copy_from_slice(&(content.len() as u16).to_be_bytes());
    let mut mac_key = MacKey::new(mac, direction.mac_key);
    let mut tag = alloc::vec![0u8; mac_key.len()];
    mac_key.mac(&[&header, &content], &mut tag);
    let mut plain = content.to_vec();
    plain.extend_from_slice(&tag);
    let iv = [0x11u8; 16];
    cbc::encrypt(&Aes::new(direction.key).expect("key"), &iv, &mut plain);
    let mut fragment = iv.to_vec();
    fragment.extend(plain);
    fragment.push(0);
    assert_eq!(
        server
            .receive(&record(23, &fragment), NOW)
            .expect_err("refused"),
        Error::BadRecordMac
    );
}

/// A connection over CBC with encrypt-then-MAC, and its keys.
fn etm_session(seed: u64) -> (Connection, Keys) {
    let (mut client, mut server, pair) = connect(pair_of(CBC), seed);
    let flights = run(&mut client, &mut server);
    assert!(server.encrypt_then_mac());
    let keys = Keys::of(&pair, &flights.server_first, CBC, true);
    (server, keys)
}

/// An encrypt-then-MAC record under `keys`, written by the client at
/// sequence 1: an IV, `plain` encrypted under it, which may be empty, and
/// a good MAC over both.
fn etm_record(keys: &Keys, plain: &[u8]) -> Vec<u8> {
    let RecordCipher::AesCbc { mac, .. } = CBC.record_cipher() else {
        panic!("CBC");
    };
    let block = keys
        .master
        .key_block(CBC, &keys.client_random, &keys.server_random)
        .expect("key block");
    let direction = block.direction(true);
    let mut plain = plain.to_vec();
    let iv = [0x22u8; 16];
    cbc::encrypt(&Aes::new(direction.key).expect("key"), &iv, &mut plain);
    let mut fragment = iv.to_vec();
    fragment.extend(plain);
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&1u64.to_be_bytes());
    header[8..11].copy_from_slice(&[23, 3, 3]);
    header[11..].copy_from_slice(&(fragment.len() as u16).to_be_bytes());
    let mut mac_key = MacKey::new(mac, direction.mac_key);
    let mut tag = alloc::vec![0u8; mac_key.len()];
    mac_key.mac(&[&header, &fragment], &mut tag);
    fragment.extend(tag);
    record(23, &fragment)
}

#[test]
fn an_encrypt_then_mac_record_with_bad_padding_under_a_good_mac_is_refused() {
    let (mut server, keys) = etm_session(144);
    // Content and padding of three bytes, one of them wrong.
    let mut plain = alloc::vec![0x42u8; 29];
    plain.extend([2, 7, 2]);
    assert_eq!(
        server
            .receive(&etm_record(&keys, &plain), NOW)
            .expect_err("refused"),
        Error::BadRecordMac
    );
}

#[test]
fn an_encrypt_then_mac_record_of_the_iv_alone_under_a_good_mac_is_refused() {
    // No block for the padding: only a peer that holds the MAC key can
    // send one.
    let (mut server, keys) = etm_session(146);
    assert_eq!(
        server
            .receive(&etm_record(&keys, &[]), NOW)
            .expect_err("refused"),
        Error::BadRecordMac
    );
}

#[test]
fn the_signaling_suite_alone_asks_for_secure_renegotiation() {
    let (mut client, mut server, _) = connect(pair_of(GCM), 123);
    let hello = super::refusals::rewrite_client_hello_parts(&client.take_output(), |parts| {
        parts
            .extensions
            .retain(|(code, _)| *code != RENEGOTIATION_INFO);
        parts
            .suites
            .push(crate::tls12::EMPTY_RENEGOTIATION_INFO_SCSV);
    });
    server.receive(&hello, NOW).expect("served");
    let flight = records(&server.take_output());
    let server_hello =
        crate::message::ServerHello::decode(&flight[0].1[4..]).expect("a ServerHello");
    let extensions = server_hello.extensions.expect("extensions");
    assert_eq!(extensions.get(RENEGOTIATION_INFO), Some(&[0u8][..]));
}

#[test]
fn a_protected_handshake_record_over_2_14_bytes_is_taken() {
    // TLS 1.2 protects records of every type, up to 2^14 + 2048 bytes
    // (RFC 5246 §6.2.3): a long renegotiating ClientHello is read whole
    // and answered with a warning.
    let pair = pair_of(GCM);
    let (mut client, mut server, pair) = connect(pair, 124);
    let flights = run(&mut client, &mut server);
    let keys = Keys::of(&pair, &flights.server_first, GCM, false);
    let mut sealer = keys.sealer(true);
    sealer
        .seal(ContentType::Handshake, &[9; 16], &mut Vec::new())
        .expect("skips sequence number 0");
    let body = alloc::vec![0u8; 19_996];
    let mut hello = alloc::vec![kind::CLIENT_HELLO, 0, 0x4e, 0x1c];
    hello.extend_from_slice(&body);
    let mut wire = Vec::new();
    sealer
        .seal(ContentType::Handshake, &hello[..1 << 14], &mut wire)
        .expect("seals");
    sealer
        .seal(ContentType::Handshake, &hello[1 << 14..], &mut wire)
        .expect("seals");
    assert!(u16::from_be_bytes([wire[3], wire[4]]) > 1 << 14);
    server.receive(&wire, NOW).expect("taken");
    assert!(server.is_connected());
}

#[test]
fn a_warning_before_the_server_hello_is_passed_over_by_a_client_that_offered_tls_1_2() {
    // OpenSSL 4.1.1's server warns with unrecognized_name before its
    // ServerHello when it does not know the client's server name, and
    // OpenSSL's client goes on (RFC 6066 §3). A client that offered TLS 1.2
    // reads an alert by TLS 1.2's rules until the ServerHello settles the
    // version; one of TLS 1.3 alone, or after a HelloRetryRequest, by TLS
    // 1.3's, where every alert but close_notify and user_canceled ends the
    // connection (RFC 9846 §6).
    let warning = record(21, &[1, 112]);
    for (client_versions, server_versions, version) in [
        (TLS12, TLS12, crate::ProtocolVersion::Tls12),
        (BOTH, TLS12, crate::ProtocolVersion::Tls12),
        (BOTH, BOTH, crate::ProtocolVersion::Tls13),
    ] {
        let pair = pair_with(
            p256_key(126),
            |c| c.protocol_versions(client_versions),
            |s| s.protocol_versions(server_versions),
        );
        let (mut client, mut server, _) = connect(pair, 126);
        server
            .receive(&client.take_output(), NOW)
            .expect("server answers");
        let mut flight = warning.clone();
        flight.extend(server.take_output());
        client
            .receive(&flight, NOW)
            .expect("the warning passed over");
        pump(&mut client, &mut server).expect("handshake");
        assert_eq!(client.protocol_version(), Some(version));
    }

    // Four in a row pass, the fifth does not.
    let pair = pair_with(p256_key(127), |c| c.protocol_versions(BOTH), |s| s);
    let (mut client, _, _) = connect(pair, 127);
    let _ = client.take_output();
    let four: Vec<u8> = (0..4).flat_map(|_| warning.clone()).collect();
    client.receive(&four, NOW).expect("four passed over");
    assert_eq!(
        client
            .receive(&warning, NOW)
            .expect_err("the fifth refused"),
        Error::UnexpectedMessage
    );

    // A client of TLS 1.3 alone takes it as the end.
    let tls13 = [crate::ProtocolVersion::Tls13];
    let pair = pair_with(p256_key(128), |c| c.protocol_versions(&tls13), |s| s);
    let (mut client, _, _) = connect(pair, 128);
    let _ = client.take_output();
    assert_eq!(
        client.receive(&warning, NOW).expect_err("ends"),
        Error::PeerAlert(AlertDescription::UnrecognizedName)
    );

    // After a HelloRetryRequest the version is TLS 1.3.
    let pair = pair_with(
        p256_key(129),
        |c| {
            c.protocol_versions(BOTH)
                .key_shares(&[crate::NamedGroup::X25519])
        },
        |s| s.groups(&[crate::NamedGroup::Secp256r1]),
    );
    let (mut client, mut server, _) = connect(pair, 129);
    server
        .receive(&client.take_output(), NOW)
        .expect("a HelloRetryRequest");
    client
        .receive(&server.take_output(), NOW)
        .expect("a second ClientHello");
    assert!(client.hello_retried());
    assert_eq!(
        client.receive(&warning, NOW).expect_err("ends"),
        Error::PeerAlert(AlertDescription::UnrecognizedName)
    );
}

#[test]
fn a_warning_alert_still_ends_a_tls_1_3_connection() {
    use crate::{CipherSuite, Sealer, TrafficSecret};
    let pair = pair_with(
        p256_key(125),
        |c| c.cipher_suites(&[CipherSuite::Aes128GcmSha256]),
        |s| s.num_tickets(0),
    );
    let (mut client, mut server, pair) = connect(pair, 125);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(
        client.protocol_version(),
        Some(crate::ProtocolVersion::Tls13)
    );
    let secret = pair.server_log.secret("SERVER_TRAFFIC_SECRET_0");
    let keys = TrafficSecret::from_bytes(CipherSuite::Aes128GcmSha256, &secret)
        .expect("secret")
        .traffic_keys()
        .expect("keys");
    let mut out = Vec::new();
    let _ = Sealer::new(keys)
        .seal(ContentType::Alert, &[1, 112], 0, &mut out)
        .expect("seals");
    assert_eq!(
        client.receive(&out, NOW).expect_err("ends"),
        Error::PeerAlert(AlertDescription::UnrecognizedName)
    );
}

/// A pair of TLS 1.2 whose client offers `alpn` and names `localhost`.
fn pair_named(alpn: &[&[u8]]) -> Pair {
    let alpn: Vec<Vec<u8>> = alpn.iter().map(|name| name.to_vec()).collect();
    pair_with(
        key_for(GCM),
        move |c| {
            let names: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
            c.protocol_versions(TLS12)
                .server_name("localhost")
                .alpn_protocols(&names)
        },
        |s| s,
    )
}

#[test]
fn a_server_hello_of_another_version_or_compression_is_refused() {
    let refused = client_refuses(pair_of(GCM), |flight| {
        rewrite_server_hello(flight, |hello| hello.legacy_version = 0x0302)
    });
    assert_eq!(
        refused,
        (Error::NoCommonVersion, AlertDescription::ProtocolVersion)
    );
    let refused = client_refuses(pair_of(GCM), |flight| {
        rewrite_record(flight, 0, |message| {
            let session_len = usize::from(message[4 + 2 + 32]);
            message[4 + 2 + 32 + 1 + session_len + 2] = 1;
        })
    });
    assert_eq!(
        refused,
        (
            Error::InvalidLegacyField,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn alpn_is_negotiated_and_a_protocol_not_offered_is_refused() {
    let pair = pair_with(
        key_for(GCM),
        |c| {
            c.protocol_versions(TLS12)
                .alpn_protocols(&[b"h2", b"http/1.1"])
        },
        |s| s.alpn_protocols(&[b"http/1.1"]),
    );
    let (mut client, mut server, _) = connect(pair, 126);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(client.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(server.alpn_protocol(), Some(&b"http/1.1"[..]));
    let refused = client_refuses(pair_named(&[b"h2"]), |flight| {
        rewrite_server_hello(flight, |hello| {
            hello
                .extensions
                .push((crate::extension::ALPN, alloc::vec![0, 3, 2, b'z', b'z']));
        })
    });
    assert_eq!(
        refused,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
    let refused = client_refuses(pair_named(&[b"h2"]), |flight| {
        rewrite_server_hello(flight, |hello| {
            hello
                .extensions
                .push((crate::extension::SERVER_NAME, alloc::vec![0, 0]));
        })
    });
    assert_eq!(refused, (Error::DecodeError, AlertDescription::DecodeError));
}

#[test]
fn an_untrusted_server_chain_is_unknown_ca() {
    let (_, other) = super::identity(p256_key(127), 2);
    let pair = pair_of(GCM);
    let client = ClientConfig::builder(other)
        .protocol_versions(TLS12)
        .build()
        .expect("client");
    let mut client = Connection::client(
        alloc::sync::Arc::new(client),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(1)),
        NOW,
    )
    .expect("client");
    let mut server = Connection::server(
        alloc::sync::Arc::clone(&pair.server),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(2)),
    );
    assert_eq!(pump(&mut client, &mut server), Err(Error::UnknownCa));
}

#[test]
fn a_server_key_exchange_in_a_group_or_scheme_the_client_did_not_offer_is_refused() {
    // A post-quantum group, which the client offered for TLS 1.3 only.
    let pair = pair_with(
        key_for(GCM),
        |c| c.protocol_versions(BOTH),
        |s| s.protocol_versions(TLS12),
    );
    let refused = client_refuses(pair, |flight| {
        rewrite_record(flight, 2, |message| {
            message[5..7].copy_from_slice(&NamedGroup::X25519MlKem768.code().to_be_bytes());
        })
    });
    assert_eq!(
        refused,
        (Error::UnofferedGroup, AlertDescription::IllegalParameter)
    );
    // A scheme TLS 1.2 signs with but the client did not list.
    let pair = pair_with(
        key_for(GCM),
        |c| {
            c.protocol_versions(TLS12)
                .signature_schemes(&[crate::SignatureScheme::EcdsaSecp256r1Sha256])
        },
        |s| s,
    );
    let refused = client_refuses(pair, |flight| {
        rewrite_record(flight, 2, |message| {
            let at = 8 + usize::from(message[7]);
            message[at..at + 2].copy_from_slice(&0x0503u16.to_be_bytes());
        })
    });
    assert_eq!(
        refused,
        (
            Error::UnofferedSignatureScheme,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn a_server_hello_done_with_a_body_is_decode_error() {
    let refused = client_refuses(pair_of(GCM), |flight| {
        rewrite_record(flight, 3, |message| *message = alloc::vec![14, 0, 0, 1, 0])
    });
    assert_eq!(refused, (Error::DecodeError, AlertDescription::DecodeError));
}

#[test]
fn a_client_certificate_of_a_type_the_request_does_not_name_is_not_sent() {
    let (certified, trusts) = super::identity(p256_key(128), 3);
    let pair = pair_with(
        key_for(GCM),
        |c| c.protocol_versions(TLS12).client_certificate(certified),
        |s| s.client_auth(crate::ClientAuth::Optional(trusts)),
    );
    let (mut client, mut server, _) = connect(pair, 129);
    server.receive(&client.take_output(), NOW).expect("hello");
    // CertificateRequest, the fourth message: rsa_sign only.
    let flight = rewrite_record(&server.take_output(), 3, |message| {
        assert_eq!(message[0], kind::CERTIFICATE_REQUEST);
        message[5] = 1;
        let _ = message.remove(6);
        let len = message.len() - 4;
        message[1..4].copy_from_slice(&(len as u32).to_be_bytes()[1..]);
        message[4] = 1;
    });
    client.receive(&flight, NOW).expect("the client answers");
    let answer = records(&client.take_output());
    assert_eq!(answer[0].1, [kind::CERTIFICATE, 0, 0, 3, 0, 0, 0]);
    assert_eq!(client.signature_scheme(), None);
}

#[test]
fn a_client_that_sent_0_rtt_data_refuses_tls_1_2() {
    use crate::MemorySessionStore;
    let store = alloc::sync::Arc::new(MemorySessionStore::new(4));
    let client_store = alloc::sync::Arc::clone(&store);
    let pair = pair_with(
        key_for(GCM),
        move |c| c.session_store(client_store).early_data(true),
        |s| s.max_early_data(1024),
    );
    let (mut client, mut server, pair) = connect(pair, 130);
    pump(&mut client, &mut server).expect("a full TLS 1.3 handshake, and tickets");
    // The same certificate, served by TLS 1.2 alone.
    let (certified, _) = super::identity(key_for(GCM), 1);
    let tls12_server = crate::ServerConfig::builder(alloc::vec![certified])
        .protocol_versions(TLS12)
        .build()
        .expect("server");
    let mut client = Connection::client(
        alloc::sync::Arc::clone(&pair.client),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(131)),
        NOW,
    )
    .expect("client");
    assert_eq!(client.send_early_data(b"0-RTT"), Ok(5));
    let mut server = Connection::server(
        alloc::sync::Arc::new(tls12_server),
        alloc::boxed::Box::new(crate::test_support::TestRng::new(132)),
    );
    let hello = client.take_output();
    let _ = server.receive(&hello, NOW);
    let flight = server.take_output();
    assert_eq!(
        client.receive(&flight, NOW).expect_err("refused"),
        Error::NoCommonVersion
    );
}

#[test]
fn a_client_hello_whose_point_formats_lack_uncompressed_is_refused() {
    let (mut client, mut server, _) = connect(pair_of(GCM), 133);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        for (code, data) in extensions.iter_mut() {
            if *code == EC_POINT_FORMATS {
                *data = alloc::vec![1, 2];
            }
        }
    });
    assert_eq!(
        server.receive(&hello, NOW).expect_err("refused"),
        Error::IllegalParameter
    );
}

#[test]
fn a_client_certificate_tls_1_2_cannot_use_is_unsupported_certificate() {
    // An ML-DSA client certificate, which no TLS 1.2 scheme signs with,
    // in place of the client's empty Certificate.
    let (_, trusts) = super::identity(p256_key(134), 4);
    let pair = pair_with(
        key_for(GCM),
        |c| c.protocol_versions(TLS12),
        |s| s.client_auth(crate::ClientAuth::Optional(trusts)),
    );
    let (mut client, mut server, _) = connect(pair, 135);
    server.receive(&client.take_output(), NOW).expect("hello");
    client
        .receive(&server.take_output(), NOW)
        .expect("server flight");
    let ml_dsa = super::self_signed(&super::ml_dsa_key(9), 5);
    let flight = rewrite_record(&client.take_output(), 0, |message| {
        assert_eq!(message[..], [kind::CERTIFICATE, 0, 0, 3, 0, 0, 0]);
        *message = crate::tls12::message::encode_certificate([ml_dsa.to_der()]).expect("encodes");
    });
    assert_eq!(
        server.receive(&flight, NOW).expect_err("refused"),
        Error::UnsupportedCertificate
    );
}

/// Runs a TLS 1.2 handshake with client authentication to the client's
/// second flight, lets `change` rewrite it, and returns the server's
/// error.
fn server_refuses_client_flight(
    trusted: bool,
    server_schemes: Option<&[crate::SignatureScheme]>,
    change: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Error {
    let (certified, trusts) = super::identity(p256_key(136), 6);
    let trusts = if trusted {
        trusts
    } else {
        super::identity(p256_key(137), 7).1
    };
    let schemes = server_schemes.map(<[_]>::to_vec);
    let pair = pair_with(
        key_for(GCM),
        |c| c.protocol_versions(TLS12).client_certificate(certified),
        move |s| {
            let s = s.client_auth(crate::ClientAuth::Required(trusts));
            match &schemes {
                Some(schemes) => s.signature_schemes(schemes),
                None => s,
            }
        },
    );
    let (mut client, mut server, _) = connect(pair, 138);
    server.receive(&client.take_output(), NOW).expect("hello");
    client
        .receive(&server.take_output(), NOW)
        .expect("server flight");
    let flight = change(&client.take_output());
    server.receive(&flight, NOW).expect_err("refused")
}

#[test]
fn a_client_chain_the_server_does_not_trust_is_unknown_ca() {
    assert_eq!(
        server_refuses_client_flight(false, None, <[u8]>::to_vec),
        Error::UnknownCa
    );
}

#[test]
fn a_client_certificate_verify_in_a_scheme_not_requested_or_broken_is_refused() {
    use crate::SignatureScheme as S;
    // The request names ECDSA with SHA-256 alone; ECDSA with SHA-384 fits
    // the client's P-256 key in TLS 1.2 but was not asked for.
    let requested = [S::EcdsaSecp256r1Sha256, S::Ed25519];
    let error = server_refuses_client_flight(true, Some(&requested), |flight| {
        rewrite_record(flight, 2, |message| {
            assert_eq!(message[0], kind::CERTIFICATE_VERIFY);
            message[4..6].copy_from_slice(&0x0503u16.to_be_bytes());
        })
    });
    assert_eq!(error, Error::UnofferedSignatureScheme);
    let error = server_refuses_client_flight(true, None, |flight| {
        rewrite_record(flight, 2, |message| {
            let last = message.len() - 1;
            message[last] ^= 1;
        })
    });
    assert_eq!(error, Error::BadSignature);
}

#[test]
fn a_client_hello_below_tls_1_2_is_protocol_version() {
    let (mut client, mut server, _) = connect(pair_of(GCM), 139);
    let hello = super::refusals::rewrite_client_hello_parts(&client.take_output(), |parts| {
        parts.legacy_version = 0x0302;
    });
    assert_eq!(
        server.receive(&hello, NOW).expect_err("refused"),
        Error::NoCommonVersion
    );
    assert_eq!(
        alert(&server.take_output(), None).1,
        AlertDescription::ProtocolVersion
    );
}

#[test]
fn a_second_client_hello_of_tls_1_2_after_a_hello_retry_request_is_refused() {
    let pair = pair_with(
        key_for(GCM),
        |c| c.protocol_versions(BOTH),
        |s| s.hello_retry_cookie(true),
    );
    let (mut client, mut server, _) = connect(pair, 140);
    server.receive(&client.take_output(), NOW).expect("retry");
    client
        .receive(&server.take_output(), NOW)
        .expect("second ClientHello");
    let output = client.take_output();
    let second = records(&output)
        .into_iter()
        .rfind(|(content_type, _)| *content_type == 22)
        .expect("a second ClientHello");
    let hello = rewrite_client_hello(&record(22, &second.1), |extensions| {
        extensions.retain(|(code, _)| *code != crate::extension::SUPPORTED_VERSIONS);
    });
    assert_eq!(
        server.receive(&hello, NOW).expect_err("refused"),
        Error::IllegalParameter
    );
}

#[test]
fn a_second_change_cipher_spec_in_the_clear_is_refused() {
    // Once the server's change_cipher_spec switched the client's keys,
    // every record is protected and opened before its type is looked at:
    // another one in the clear does not open, as both oracles answer it.
    let (mut client, mut server, _) = connect(pair_of(GCM), 145);
    server.receive(&client.take_output(), NOW).expect("hello");
    client
        .receive(&server.take_output(), NOW)
        .expect("server flight");
    server
        .receive(&client.take_output(), NOW)
        .expect("client flight");
    let flight = insert_record(&server.take_output(), 1, &record(20, &[1]));
    assert_eq!(
        client.receive(&flight, NOW).expect_err("refused"),
        Error::BadRecordMac
    );
}

#[test]
fn a_hello_request_with_a_body_after_the_handshake_is_decode_error() {
    let (mut client, mut server, pair) = connect(pair_of(GCM), 146);
    let flights = run(&mut client, &mut server);
    let keys = Keys::of(&pair, &flights.server_first, GCM, false);
    let mut sealer = keys.sealer(false);
    sealer
        .seal(ContentType::Handshake, &[9; 16], &mut Vec::new())
        .expect("skips sequence number 0");
    let mut out = Vec::new();
    sealer
        .seal(
            ContentType::Handshake,
            &[kind::HELLO_REQUEST, 0, 0, 1, 0],
            &mut out,
        )
        .expect("seals");
    assert_eq!(
        client.receive(&out, NOW).expect_err("refused"),
        Error::DecodeError
    );
}

#[test]
fn a_client_hello_to_a_client_after_the_handshake_is_unexpected_message() {
    let (mut client, mut server, pair) = connect(pair_of(GCM), 147);
    let flights = run(&mut client, &mut server);
    let keys = Keys::of(&pair, &flights.server_first, GCM, false);
    let mut sealer = keys.sealer(false);
    sealer
        .seal(ContentType::Handshake, &[9; 16], &mut Vec::new())
        .expect("skips sequence number 0");
    let mut out = Vec::new();
    sealer
        .seal(
            ContentType::Handshake,
            &[kind::CLIENT_HELLO, 0, 0, 2, 3, 3],
            &mut out,
        )
        .expect("seals");
    assert_eq!(
        client.receive(&out, NOW).expect_err("refused"),
        Error::UnexpectedMessage
    );
}
