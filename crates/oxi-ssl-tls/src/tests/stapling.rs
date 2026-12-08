//! OCSP stapling (RFC 6066 §8, RFC 9846 §4.4.2.1): a client that asks
//! gets the responses its server's stapler gives, in TLS 1.3's
//! CertificateEntry or TLS 1.2's CertificateStatus, in its verifier and
//! its connection; and each side refuses a stapled response that breaks
//! the rules: one not asked for, out of place, malformed, or too long.

use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::Mutex;

use oxi_ssl_x509::Certificate;

use super::refusals::{
    message, records, rewrite_client_hello, rewrite_server_hello, server_flight_refused,
    server_refuses,
};
use super::resumption::run;
use super::tls12::{TLS12, key_for, test_psk};
use super::tls12_refusals::{self, GCM, insert_record, rewrite_record};
use super::{NOW, TrustExactly, connect, ed25519_key, pair_with, pump, self_signed};
use crate::codec::Writer;
use crate::extension::{self, STATUS_REQUEST};
use crate::message::kind;
use crate::tls12::message::encode_certificate_status;
use crate::{
    AlertDescription, CertificateVerifier, CertifiedKey, ClientConfig, Connection, Error,
    NamedGroup, OcspStapler, ProtocolVersion, ServerConfig, Tls12CipherSuite, UnixTime,
};

/// A stapler that gives the same responses for every chain, and counts
/// its calls.
pub(crate) struct Fixed {
    responses: Vec<Option<Vec<u8>>>,
    calls: Mutex<usize>,
    /// The version of each call.
    versions: Mutex<Vec<ProtocolVersion>>,
}

impl Fixed {
    pub(crate) fn new(responses: &[Option<&[u8]>]) -> Arc<Self> {
        Arc::new(Self {
            responses: responses.iter().map(|r| r.map(<[u8]>::to_vec)).collect(),
            calls: Mutex::new(0),
            versions: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> usize {
        *self.calls.lock().expect("lock")
    }
}

impl OcspStapler for Fixed {
    fn ocsp_responses(
        &self,
        _chain: &[Certificate],
        version: ProtocolVersion,
    ) -> Vec<Option<Vec<u8>>> {
        *self.calls.lock().expect("lock") += 1;
        if let Ok(mut versions) = self.versions.lock() {
            versions.push(version);
        }
        self.responses.clone()
    }
}

/// Trusts one end-entity certificate, as [`TrustExactly`] does, and keeps
/// the OCSP responses it was handed.
struct Keeps {
    trust: TrustExactly,
    seen: Mutex<Option<Vec<Option<Vec<u8>>>>>,
}

impl CertificateVerifier for Keeps {
    fn verify(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        ocsp_responses: &[Option<Vec<u8>>],
        server_name: Option<&str>,
        now: UnixTime,
    ) -> Result<(), Error> {
        *self.seen.lock().expect("lock") = Some(ocsp_responses.to_vec());
        self.trust
            .verify(end_entity, intermediates, ocsp_responses, server_name, now)
    }
}

const LEAF: &[u8] = crate::test_support::TRY_LATER;

/// The second certificate of [`staple`]'s chain.
fn second_certificate() -> Certificate {
    self_signed(&ed25519_key(70), 2)
}

/// A successful response that names `certificate`, self-issued, under
/// `serial` (its own when `None`).
fn naming(certificate: &Certificate, serial: Option<u64>) -> Vec<u8> {
    naming_under(certificate, certificate, serial)
}

/// A successful response that names `certificate`'s serial number (or
/// `serial`) under `issuer`'s name and key.
fn naming_under(certificate: &Certificate, issuer: &Certificate, serial: Option<u64>) -> Vec<u8> {
    use oxi_ssl_ocsp::{
        BasicResponseBuilder, CertId, CertStatus, OcspResponse, ResponderId, SingleResponse,
        default_signature_algorithm,
    };
    let serial = serial.map_or_else(
        || certificate.serial_number().clone(),
        oxi_ssl_x509::SerialNumber::from,
    );
    let id = CertId::new(oxi_ssl_hash::Algorithm::Sha1, issuer, &serial).expect("id");
    let time = oxi_ssl_asn1::DateTime::new(2026, 6, 1, 0, 0, 0).expect("time");
    let key = ed25519_key(71);
    let builder = BasicResponseBuilder::new(ResponderId::ByKey(alloc::vec![7; 20]), time)
        .response(SingleResponse::new(id, CertStatus::Good, time));
    let algorithm = default_signature_algorithm(&key, None).expect("algorithm");
    OcspResponse::successful(builder.sign_deterministic(&key, &algorithm).expect("signs"))
        .into_der()
}

/// A server with a chain of two certificates and `stapler`, and a client
/// of `versions` that asks for OCSP responses when `asks` says so.
struct Staple {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    verifier: Arc<Keeps>,
}

fn staple(
    versions: &[ProtocolVersion],
    asks: bool,
    stapler: Option<Arc<Fixed>>,
    suite: Tls12CipherSuite,
) -> Staple {
    let key = key_for(suite);
    let leaf = self_signed(&key, 1);
    let second = second_certificate();
    let certified = CertifiedKey::new(alloc::vec![leaf.clone(), second], key).expect("pair");
    let verifier = Arc::new(Keeps {
        trust: TrustExactly(leaf),
        seen: Mutex::new(None),
    });
    let client = ClientConfig::builder(verifier.clone())
        .protocol_versions(versions)
        .tls12_cipher_suites(&[suite])
        .status_request(asks)
        .build()
        .expect("client");
    let mut server = ServerConfig::builder(alloc::vec![certified]);
    if let Some(stapler) = stapler {
        server = server.ocsp_stapler(stapler);
    }
    Staple {
        client: Arc::new(client),
        server: Arc::new(server.build().expect("server")),
        verifier,
    }
}

impl Staple {
    fn connect(&self, seed: u64) -> (Connection, Connection) {
        let client = Connection::client(
            Arc::clone(&self.client),
            Box::new(crate::test_support::TestRng::new(seed)),
            NOW,
        )
        .expect("client starts");
        let server = Connection::server(
            Arc::clone(&self.server),
            Box::new(crate::test_support::TestRng::new(seed + 1)),
        );
        (client, server)
    }

    fn handshake(&self, seed: u64) -> (Connection, Connection) {
        let (mut client, mut server) = self.connect(seed);
        pump(&mut client, &mut server).expect("handshake");
        assert!(client.is_connected(), "client: {:?}", client.error());
        assert!(server.is_connected(), "server: {:?}", server.error());
        (client, server)
    }

    fn seen(&self) -> Option<Vec<Option<Vec<u8>>>> {
        self.verifier.seen.lock().expect("lock").clone()
    }
}

const TLS13: &[ProtocolVersion] = &[ProtocolVersion::Tls13];
const RSA: Tls12CipherSuite = Tls12CipherSuite::RsaAes128GcmSha256;

fn owned(responses: &[Option<&[u8]>]) -> Vec<Option<Vec<u8>>> {
    responses.iter().map(|r| r.map(<[u8]>::to_vec)).collect()
}

#[test]
fn a_tls13_client_that_asks_gets_each_entry_s_response_in_its_verifier_and_connection() {
    let second = naming(&second_certificate(), None);
    for responses in [
        &[Some(LEAF), Some(second.as_slice())][..],
        &[None, Some(second.as_slice())],
        &[Some(LEAF)],
    ] {
        let stapler = Fixed::new(responses);
        let setup = staple(TLS13, true, Some(stapler.clone()), GCM);
        let (client, server) = setup.handshake(1);
        let mut expected = owned(responses);
        expected.resize(2, None);
        assert_eq!(client.ocsp_responses(), &expected[..], "{responses:?}");
        assert_eq!(setup.seen(), Some(expected));
        assert_eq!(stapler.calls(), 1);
        assert_eq!(
            *stapler.versions.lock().expect("lock"),
            [ProtocolVersion::Tls13]
        );
        assert!(server.ocsp_responses().is_empty());
    }
}

#[test]
fn a_client_that_does_not_ask_gets_nothing_and_the_stapler_is_not_called() {
    for versions in [TLS13, TLS12] {
        let stapler = Fixed::new(&[Some(LEAF)]);
        let setup = staple(versions, false, Some(stapler.clone()), GCM);
        let (client, _) = setup.handshake(2);
        assert!(client.ocsp_responses().is_empty());
        assert_eq!(stapler.calls(), 0, "{versions:?}");
    }
}

#[test]
fn a_server_with_no_response_staples_nothing() {
    for versions in [TLS13, TLS12] {
        for stapler in [None, Some(Fixed::new(&[])), Some(Fixed::new(&[None]))] {
            let setup = staple(versions, true, stapler, GCM);
            let (client, _) = setup.handshake(3);
            assert!(client.ocsp_responses().is_empty(), "{versions:?}");
            assert_eq!(setup.seen(), Some(Vec::new()));
        }
    }
}

#[test]
fn a_tls12_server_announces_and_staples_the_end_entity_s_response_after_its_certificate() {
    let second = naming(&second_certificate(), None);
    for suite in [GCM, RSA] {
        let stapler = Fixed::new(&[Some(LEAF), Some(&second)]);
        let setup = staple(TLS12, true, Some(stapler.clone()), suite);
        let (mut client, mut server) = setup.connect(4);
        server.receive(&client.take_output(), NOW).expect("hello");
        let flight = server.take_output();
        let messages = records(&flight);
        let hello = crate::message::ServerHello::decode(&messages[0].1[4..]).expect("hello");
        let extensions = hello.extensions.expect("extensions");
        assert_eq!(extensions.get(STATUS_REQUEST), Some(&[][..]));
        assert_eq!(messages[1].1[0], kind::CERTIFICATE);
        assert_eq!(
            messages[2].1,
            encode_certificate_status(LEAF).expect("encodes")
        );
        client.receive(&flight, NOW).expect("server flight");
        pump(&mut client, &mut server).expect("handshake");
        assert!(client.is_connected() && server.is_connected());
        // The chain was checked before the CertificateStatus came.
        assert_eq!(setup.seen(), Some(Vec::new()));
        assert_eq!(client.ocsp_responses(), &[Some(LEAF.to_vec()), None][..]);
        assert_eq!(stapler.calls(), 1);
        assert_eq!(
            *stapler.versions.lock().expect("lock"),
            [ProtocolVersion::Tls12]
        );
    }
    // Nothing to staple: no announcement and no CertificateStatus.
    let setup = staple(TLS12, true, Some(Fixed::new(&[None, Some(&second)])), GCM);
    let (mut client, mut server) = setup.connect(5);
    server.receive(&client.take_output(), NOW).expect("hello");
    let flight = server.take_output();
    let messages = records(&flight);
    let hello = crate::message::ServerHello::decode(&messages[0].1[4..]).expect("hello");
    assert!(
        !hello
            .extensions
            .expect("extensions")
            .contains(STATUS_REQUEST)
    );
    assert_eq!(messages[2].1[0], kind::SERVER_KEY_EXCHANGE);
    client.receive(&flight, NOW).expect("server flight");
}

#[test]
fn an_announced_status_may_be_left_out() {
    // RFC 6066 §8: a server that announced a status may still send none.
    // The flight passes and the client answers it; the rewrite breaks the
    // transcript, so the handshake would not finish.
    let setup = staple(TLS12, true, Some(Fixed::new(&[Some(LEAF)])), GCM);
    let (mut client, mut server) = setup.connect(6);
    server.receive(&client.take_output(), NOW).expect("hello");
    let flight = tls12_refusals::drop_record(&server.take_output(), 2);
    client.receive(&flight, NOW).expect("taken without it");
    assert!(client.has_output());
    assert!(client.ocsp_responses().is_empty());
}

#[test]
fn a_resumption_staples_nothing() {
    for versions in [TLS13, TLS12] {
        let stapler = Fixed::new(&[Some(LEAF)]);
        let for_server = stapler.clone();
        let store = Arc::new(crate::MemorySessionStore::new(4));
        let pair = pair_with(
            key_for(GCM),
            |c| {
                c.protocol_versions(versions)
                    .tls12_cipher_suites(&[GCM])
                    .status_request(true)
                    .session_store(store)
            },
            move |s| {
                s.ticket_key(super::resumption::ticket_key(7))
                    .ocsp_stapler(for_server)
            },
        );
        let (first, _) = run(&pair, 7);
        assert_eq!(first.ocsp_responses(), &[Some(LEAF.to_vec())][..]);
        let (second, _) = run(&pair, 9);
        assert!(second.is_resumed(), "{versions:?}");
        assert!(second.ocsp_responses().is_empty());
        assert_eq!(stapler.calls(), 1);
    }
}

#[test]
fn a_hello_retry_request_keeps_the_request() {
    let stapler = Fixed::new(&[Some(LEAF)]);
    let for_server = stapler.clone();
    let pair = pair_with(
        ed25519_key(71),
        |c| {
            c.status_request(true)
                .groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
                .key_shares(&[NamedGroup::X25519])
        },
        move |s| s.groups(&[NamedGroup::Secp256r1]).ocsp_stapler(for_server),
    );
    let (mut client, mut server, _) = connect(pair, 72);
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.hello_retried());
    assert_eq!(client.ocsp_responses(), &[Some(LEAF.to_vec())][..]);
}

/// A TLS 1.2 pair of `suite` whose client asks and whose server staples
/// `response`, for the refusals.
fn pair12(response: Option<&[u8]>) -> super::Pair {
    let stapler = Fixed::new(&[response]);
    pair_with(
        key_for(GCM),
        |c| c.protocol_versions(TLS12).status_request(true),
        move |s| s.protocol_versions(TLS12).ocsp_stapler(stapler),
    )
}

fn certificate_status_record(response: &[u8]) -> Vec<u8> {
    super::refusals::record(22, &encode_certificate_status(response).expect("encodes"))
}

#[test]
fn a_tls12_status_out_of_place_or_unannounced_is_unexpected_message() {
    let unexpected = (
        Error::UnexpectedMessage,
        AlertDescription::UnexpectedMessage,
    );
    // The client asked, but the server had nothing and announced nothing.
    let unannounced = tls12_refusals::client_refuses(pair12(None), |flight| {
        insert_record(flight, 2, &certificate_status_record(LEAF))
    });
    assert_eq!(unannounced, unexpected);
    // After the ServerKeyExchange.
    let late = tls12_refusals::client_refuses(pair12(Some(LEAF)), |flight| {
        let moved = tls12_refusals::drop_record(flight, 2);
        insert_record(&moved, 3, &certificate_status_record(LEAF))
    });
    assert_eq!(late, unexpected);
    // Twice.
    let twice = tls12_refusals::client_refuses(pair12(Some(LEAF)), |flight| {
        insert_record(flight, 3, &certificate_status_record(LEAF))
    });
    assert_eq!(twice, unexpected);
    // Before the Certificate.
    let early = tls12_refusals::client_refuses(pair12(Some(LEAF)), |flight| {
        let moved = tls12_refusals::drop_record(flight, 2);
        insert_record(&moved, 1, &certificate_status_record(LEAF))
    });
    assert_eq!(early, unexpected);
    // In a PSK handshake, which has no Certificate for a status to follow,
    // though the ServerHello announced one: both oracles refuse it, and go
    // on without it.
    for suite in [
        Tls12CipherSuite::PskAes128GcmSha256,
        Tls12CipherSuite::EcdhePskAes128CbcSha256,
        Tls12CipherSuite::DhePskAes256GcmSha384,
    ] {
        let pair = || {
            pair_with(
                key_for(suite),
                |c| {
                    c.protocol_versions(TLS12)
                        .tls12_cipher_suites(&[suite])
                        .psk(test_psk())
                        .status_request(true)
                },
                |s| {
                    s.protocol_versions(TLS12)
                        .tls12_cipher_suites(&[suite])
                        .psk(test_psk())
                },
            )
        };
        let announce = |flight: &[u8]| {
            rewrite_server_hello(flight, |hello| {
                hello.extensions.push((STATUS_REQUEST, Vec::new()));
            })
        };
        let (mut client, mut server, _) = connect(pair(), 75);
        server.receive(&client.take_output(), NOW).expect("hello");
        let flight = announce(&server.take_output());
        client.receive(&flight, NOW).expect("announced, none sent");
        let refused = tls12_refusals::client_refuses(pair(), |flight| {
            insert_record(&announce(flight), 1, &certificate_status_record(LEAF))
        });
        assert_eq!(refused, unexpected, "{suite:?}");
    }
}

#[test]
fn a_tls12_announcement_must_be_asked_for_and_empty() {
    // A client that did not ask.
    let pair = pair_with(key_for(GCM), |c| c.protocol_versions(TLS12), |s| s);
    let refused = tls12_refusals::client_refuses(pair, |flight| {
        rewrite_server_hello(flight, |hello| {
            hello.extensions.push((STATUS_REQUEST, Vec::new()));
        })
    });
    assert_eq!(
        refused,
        (
            Error::UnsolicitedExtension,
            AlertDescription::UnsupportedExtension
        )
    );
    let refused = tls12_refusals::client_refuses(pair12(Some(LEAF)), |flight| {
        rewrite_server_hello(flight, |hello| {
            for (code, data) in &mut hello.extensions {
                if *code == STATUS_REQUEST {
                    *data = alloc::vec![0];
                }
            }
        })
    });
    assert_eq!(refused, (Error::DecodeError, AlertDescription::DecodeError));
}

#[test]
fn a_tls12_status_over_16_kib_is_illegal_parameter_and_one_of_16_kib_is_taken() {
    let largest = crate::test_support::ocsp_response((1 << 14) - 4);
    let setup = pair12(Some(&largest));
    let (mut client, mut server, _) = connect(setup, 73);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(client.ocsp_responses(), &[Some(largest)][..]);
    let over = crate::test_support::ocsp_response((1 << 14) - 3);
    let refused = tls12_refusals::client_refuses(pair12(Some(&over)), |flight| flight.to_vec());
    assert_eq!(
        refused,
        (
            Error::HandshakeMessageTooLarge,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn a_status_of_another_type_or_with_no_response_is_decode_error() {
    for change in [(|m: &mut Vec<u8>| m[4] = 2) as fn(&mut Vec<u8>), |m| {
        m.truncate(8)
    }] {
        let refused = tls12_refusals::client_refuses(pair12(Some(LEAF)), |flight| {
            rewrite_record(flight, 2, |message| {
                change(message);
                let len = u32::try_from(message.len() - 4).expect("fits");
                message[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
            })
        });
        assert_eq!(refused, (Error::DecodeError, AlertDescription::DecodeError));
    }
    // TLS 1.3: an entry's status of another type.
    let stapler = Fixed::new(&[Some(LEAF)]);
    let pair = pair_with(
        ed25519_key(74),
        |c| {
            c.status_request(true)
                .groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
        },
        move |s| s.groups(&[NamedGroup::X25519]).ocsp_stapler(stapler),
    );
    let refused = server_flight_refused(pair, |messages| {
        let certificate =
            crate::message::CertificateMessage::decode(&messages[1][4..]).expect("decodes");
        let der = certificate.entries[0].cert_data.to_vec();
        let mut w = Writer::new();
        w.vec8(|_| {});
        w.vec24(|w| {
            w.vec24(|w| w.bytes(&der));
            w.vec16(|w| {
                extension::write(w, STATUS_REQUEST, |w| {
                    w.u8(2);
                    w.vec24(|w| w.bytes(LEAF));
                });
            });
        });
        messages[1] = message(kind::CERTIFICATE, &w.finish().expect("encodes"));
    });
    assert_eq!(refused, (Error::DecodeError, AlertDescription::DecodeError));
}

#[test]
fn a_tls13_response_too_long_for_its_extension_fails_the_server_with_internal_error() {
    let fits = crate::test_support::ocsp_response(0xffff - 8);
    let stapler = Fixed::new(&[Some(&fits)]);
    let pair = pair_with(
        ed25519_key(75),
        |c| c.status_request(true),
        move |s| s.ocsp_stapler(stapler),
    );
    let (mut client, mut server, _) = connect(pair, 76);
    pump(&mut client, &mut server).expect("handshake");
    assert_eq!(client.ocsp_responses(), &[Some(fits)][..]);

    let over = crate::test_support::ocsp_response(0xffff - 7);
    let stapler = Fixed::new(&[Some(&over)]);
    let pair = pair_with(
        ed25519_key(75),
        |c| c.status_request(true),
        move |s| s.ocsp_stapler(stapler),
    );
    let (mut client, mut server, _) = connect(pair, 76);
    let error = server
        .receive(&client.take_output(), NOW)
        .expect_err("refused");
    assert_eq!(error, Error::InvalidConfig);
    assert_eq!(error.alert(), AlertDescription::InternalError);
}

#[test]
fn a_malformed_request_is_decode_error_and_another_type_is_not_answered() {
    let pair = pair_with(
        ed25519_key(77),
        |c| c.status_request(true),
        |s| s.ocsp_stapler(Fixed::new(&[Some(LEAF)])),
    );
    let refused = server_refuses(pair, |extensions| {
        for (code, data) in extensions.iter_mut() {
            if *code == STATUS_REQUEST {
                data.push(0);
            }
        }
    });
    assert_eq!(refused, (Error::DecodeError, AlertDescription::DecodeError));
    // status_type 2: the server answers without a response.
    let stapler = Fixed::new(&[Some(LEAF)]);
    let for_server = stapler.clone();
    let pair = pair_with(
        ed25519_key(78),
        |c| c.status_request(true),
        move |s| s.ocsp_stapler(for_server),
    );
    let (mut client, mut server, _) = connect(pair, 79);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        for (code, data) in extensions.iter_mut() {
            if *code == STATUS_REQUEST {
                data[0] = 2;
            }
        }
    });
    server.receive(&hello, NOW).expect("taken");
    assert!(server.take_output().len() > 100);
    assert_eq!(stapler.calls(), 0);
}

#[test]
fn a_stapled_response_that_does_not_parse_is_bad_certificate_status_response() {
    // As both oracles' clients refuse it, in TLS 1.3 before the chain is
    // checked. A server of this crate staples no such response, so these
    // flights are rewritten.
    let bad = (
        Error::BadCertificateStatusResponse,
        AlertDescription::BadCertificateStatusResponse,
    );
    for bytes in [&b"garbage!"[..], &[0x30, 0], &[0x30, 0x03, 0x0a, 0x01]] {
        let refused = tls12_refusals::client_refuses(pair12(Some(LEAF)), |flight| {
            rewrite_record(flight, 2, |message| {
                *message = encode_certificate_status(bytes).expect("encodes");
            })
        });
        assert_eq!(refused, bad, "{bytes:?}");
        let pair = pair_with(
            ed25519_key(74),
            |c| {
                c.status_request(true)
                    .groups(&[NamedGroup::X25519])
                    .key_shares(&[NamedGroup::X25519])
            },
            |s| s.groups(&[NamedGroup::X25519]),
        );
        let refused = server_flight_refused(pair, |messages| {
            let certificate =
                crate::message::CertificateMessage::decode(&messages[1][4..]).expect("decodes");
            let der = certificate.entries[0].cert_data.to_vec();
            let mut w = Writer::new();
            w.vec8(|_| {});
            w.vec24(|w| {
                w.vec24(|w| w.bytes(&der));
                w.vec16(|w| {
                    extension::write(w, STATUS_REQUEST, |w| {
                        crate::extension::write_certificate_status(w, bytes);
                    });
                });
            });
            messages[1] = message(kind::CERTIFICATE, &w.finish().expect("encodes"));
        });
        assert_eq!(refused, bad, "{bytes:?}");
    }
}

#[test]
fn a_response_is_stapled_only_to_the_certificate_it_names() {
    // As OpenSSL's server staples it: a successful response must name its
    // certificate by serial number and issuer name; one that is not
    // successful goes with the end-entity certificate alone.
    let second = second_certificate();
    let names_second = naming(&second, None);
    let other_serial = naming(&second, Some(99));
    // The second certificate's serial number under the first's name.
    let other_issuer = naming_under(&second, &self_signed(&ed25519_key(72), 1), None);
    for (responses, stapled) in [
        (vec![Some(names_second.clone()), None], vec![]),
        (vec![None, Some(other_serial.clone())], vec![]),
        (vec![None, Some(other_issuer.clone())], vec![]),
        (
            vec![Some(LEAF.to_vec()), Some(LEAF.to_vec())],
            vec![Some(LEAF.to_vec()), None],
        ),
        (
            vec![Some(b"garbage".to_vec()), Some(names_second.clone())],
            vec![None, Some(names_second.clone())],
        ),
    ] {
        let borrowed: Vec<Option<&[u8]>> = responses.iter().map(Option::as_deref).collect();
        let setup = staple(TLS13, true, Some(Fixed::new(&borrowed)), GCM);
        let (client, _) = setup.handshake(81);
        assert_eq!(client.ocsp_responses(), &stapled[..], "{responses:?}");
    }
    // In TLS 1.2, the end-entity certificate's must name it too.
    let setup = staple(TLS12, true, Some(Fixed::new(&[Some(&names_second)])), GCM);
    let (client, _) = setup.handshake(82);
    assert!(client.ocsp_responses().is_empty());
    let chain = [second];
    assert!(crate::ocsp_response_fits(&names_second, &chain, 0));
    assert!(!crate::ocsp_response_fits(&other_serial, &chain, 0));
    assert!(!crate::ocsp_response_fits(&other_issuer, &chain, 0));
    assert!(!crate::ocsp_response_fits(&names_second, &chain, 1));
}
