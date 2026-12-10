//! Refusals: a peer built from this crate's own codec sends a broken
//! message, and the other side must refuse it with the right error and
//! send the alert that error names.
//!
//! The broken messages are made by rewriting what a real client or server
//! of this crate sent: a plaintext hello is decoded and encoded again with
//! a change, and an encrypted flight is opened with the secret from the
//! sender's key log, changed, and sealed again under the same key.

use alloc::vec::Vec;

use super::{NOW, Pair, connect, identity, ml_dsa_key, p256_key, pair_with, pump};
use crate::codec::Writer;
use crate::extension::{self, Carrier, Extensions};
use crate::message::{ClientHello, DOWNGRADE_SENTINELS, ServerHello, kind};
use crate::signature::{Signer, certificate_verify_content};
use crate::test_support::TestRng;
use crate::{
    AlertDescription, CipherSuite, ClientConfig, Connection, ContentType, Deframer, Error,
    HandshakeReassembler, NamedGroup, Opener, ProtocolVersion, Sealer, ServerConfig,
    SignatureScheme, TrafficSecret, Transcript,
};

/// Every record in `bytes` as (content type, fragment).
pub(crate) fn records(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut deframer = Deframer::new();
    deframer.push(bytes);
    let mut out = Vec::new();
    while let Some(record) = deframer.next_record().expect("records") {
        out.push((record.content_type.code(), record.fragment.to_vec()));
    }
    out
}

pub(crate) fn record(content_type: u8, fragment: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![content_type, 3, 3];
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    out
}

pub(crate) fn messages(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut reassembler = HandshakeReassembler::new(1 << 20);
    reassembler.push(bytes);
    let mut out = Vec::new();
    while let Some(message) = reassembler.next_message().expect("messages") {
        out.push(message.encoded.to_vec());
    }
    out
}

fn owned(extensions: &Extensions<'_>, block: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let _ = extensions;
    let mut reader = crate::codec::Reader::new(block);
    let mut out = Vec::new();
    while !reader.is_empty() {
        let code = reader.u16().expect("type");
        out.push((code, reader.vec16(0, 0xffff).expect("data").to_vec()));
    }
    out
}

fn write_extensions(w: &mut Writer, extensions: &[(u16, Vec<u8>)]) {
    w.vec16(|w| {
        for (code, data) in extensions {
            extension::write(w, *code, |w| w.bytes(data));
        }
    });
}

/// Rewrites the extensions of the ClientHello at the start of `bytes`.
pub(crate) fn rewrite_client_hello(
    bytes: &[u8],
    change: impl FnOnce(&mut Vec<(u16, Vec<u8>)>),
) -> Vec<u8> {
    rewrite_client_hello_parts(bytes, |hello| change(&mut hello.extensions))
}

/// The parts of a ClientHello to rewrite.
#[derive(Clone)]
pub(crate) struct ClientHelloParts {
    pub(crate) legacy_version: u16,
    pub(crate) random: [u8; 32],
    pub(crate) session_id: Vec<u8>,
    pub(crate) suites: Vec<u16>,
    pub(crate) compression: Vec<u8>,
    pub(crate) extensions: Vec<(u16, Vec<u8>)>,
}

/// Rewrites the ClientHello at the start of `bytes`.
pub(crate) fn rewrite_client_hello_parts(
    bytes: &[u8],
    change: impl FnOnce(&mut ClientHelloParts),
) -> Vec<u8> {
    let records = records(bytes);
    let message = &records[0].1;
    let hello = ClientHello::decode(&message[4..]).expect("a ClientHello");
    let mut parts = ClientHelloParts {
        legacy_version: u16::from_be_bytes([message[4], message[5]]),
        random: hello.random,
        session_id: hello.session_id.to_vec(),
        suites: hello.cipher_suites.iter().collect(),
        compression: hello.compression_methods.to_vec(),
        extensions: owned(
            hello.extensions.as_ref().expect("extensions"),
            client_hello_block(&message[4..]),
        ),
    };
    change(&mut parts);
    let mut w = Writer::new();
    w.u8(kind::CLIENT_HELLO);
    w.vec24(|w| {
        w.u16(parts.legacy_version);
        w.bytes(&parts.random);
        w.vec8(|w| w.bytes(&parts.session_id));
        w.vec16(|w| {
            for &suite in &parts.suites {
                w.u16(suite);
            }
        });
        w.vec8(|w| w.bytes(&parts.compression));
        write_extensions(w, &parts.extensions);
    });
    record(22, &w.finish().expect("encodes"))
}

/// The extension block content of a ClientHello body.
fn client_hello_block(body: &[u8]) -> &[u8] {
    let mut reader = crate::codec::Reader::new(body);
    reader.take(2 + 32).expect("version and random");
    reader.vec8(0, 32).expect("session id");
    reader.vec16(2, 0xfffe).expect("suites");
    reader.vec8(1, 255).expect("compression");
    reader.vec16(0, 0xffff).expect("extensions")
}

/// The parts of a ServerHello to rewrite.
pub(crate) struct ServerHelloParts {
    pub(crate) legacy_version: u16,
    pub(crate) random: [u8; 32],
    pub(crate) session_id: Vec<u8>,
    pub(crate) suite: u16,
    pub(crate) extensions: Vec<(u16, Vec<u8>)>,
}

/// Rewrites the ServerHello that starts `bytes`, keeping the records after
/// it.
pub(crate) fn rewrite_server_hello(
    bytes: &[u8],
    change: impl FnOnce(&mut ServerHelloParts),
) -> Vec<u8> {
    let records = records(bytes);
    let message = &records[0].1;
    let hello = ServerHello::decode(&message[4..]).expect("a ServerHello");
    let block =
        &message[message.len() - hello.extensions.as_ref().map_or(0, |_| block_len(message))..];
    let mut parts = ServerHelloParts {
        legacy_version: u16::from_be_bytes([message[4], message[5]]),
        random: hello.random,
        session_id: hello.session_id_echo.to_vec(),
        suite: hello.cipher_suite,
        extensions: owned(&Extensions::default(), block),
    };
    change(&mut parts);
    let mut w = Writer::new();
    w.u8(kind::SERVER_HELLO);
    w.vec24(|w| {
        w.u16(parts.legacy_version);
        w.bytes(&parts.random);
        w.vec8(|w| w.bytes(&parts.session_id));
        w.u16(parts.suite);
        w.u8(0);
        write_extensions(w, &parts.extensions);
    });
    let mut out = record(22, &w.finish().expect("encodes"));
    for (content_type, fragment) in &records[1..] {
        out.extend(record(*content_type, fragment));
    }
    out
}

/// The length of the extension block content at the end of a ServerHello
/// message.
fn block_len(message: &[u8]) -> usize {
    let session_len = usize::from(message[4 + 2 + 32]);
    let at = 4 + 2 + 32 + 1 + session_len + 2 + 1;
    message.len() - at - 2
}

/// Opens the protected records of `bytes` under `secret`, lets `change`
/// edit the handshake messages they carry, and seals them again under the
/// same key; plaintext records stay as they were.
pub(crate) fn rewrite_flight(
    bytes: &[u8],
    suite: CipherSuite,
    secret: &[u8],
    change: impl FnOnce(&mut Vec<Vec<u8>>),
) -> Vec<u8> {
    let keys = || {
        TrafficSecret::from_bytes(suite, secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys")
    };
    let mut opener = Opener::new(keys());
    let mut out = Vec::new();
    let mut plaintext = Vec::new();
    let mut deframer = Deframer::new();
    deframer.push(bytes);
    while let Some(record) = deframer.next_record().expect("records") {
        if record.content_type == ContentType::ApplicationData {
            let opened = opener.open(record).expect("opens");
            assert_eq!(opened.content_type, ContentType::Handshake);
            plaintext.extend_from_slice(opened.content);
        } else {
            let content_type = record.content_type.code();
            out.extend(super::refusals::record(content_type, record.fragment));
        }
    }
    let mut messages = messages(&plaintext);
    change(&mut messages);
    let mut sealer = Sealer::new(keys());
    let flight: Vec<u8> = messages.concat();
    for chunk in flight.chunks(1 << 14) {
        let _ = sealer
            .seal(ContentType::Handshake, chunk, 0, &mut out)
            .expect("seals");
    }
    out
}

/// The alert at the end of `bytes`: in the clear, or opened under
/// `secret` as the first record sealed under it.
pub(crate) fn alert(bytes: &[u8], protected: Option<(CipherSuite, &[u8])>) -> AlertDescription {
    let records = records(bytes);
    let (content_type, fragment) = records.last().expect("an alert record");
    match (content_type, protected) {
        (21, _) => AlertDescription::from_code(fragment[1]),
        (23, Some((suite, secret))) => {
            let keys = TrafficSecret::from_bytes(suite, secret)
                .expect("secret")
                .traffic_keys()
                .expect("keys");
            let mut opener = Opener::new(keys);
            let mut deframer = Deframer::new();
            deframer.push(bytes);
            let mut last = None;
            while let Some(record) = deframer.next_record().expect("records") {
                if record.content_type == ContentType::ApplicationData
                    && let Ok(opened) = opener.open(record)
                    && opened.content_type == ContentType::Alert
                {
                    last = Some(AlertDescription::from_code(opened.content[1]));
                }
            }
            last.expect("a protected alert")
        }
        _ => panic!("no alert in {content_type}"),
    }
}

pub(crate) fn find(extensions: &[(u16, Vec<u8>)], code: u16) -> usize {
    extensions
        .iter()
        .position(|(seen, _)| *seen == code)
        .expect("extension present")
}

/// A client offering only `group`, against a server accepting it.
pub(crate) fn single_group(group: NamedGroup) -> Pair {
    pair_with(
        ml_dsa_key(30),
        |c| c.groups(&[group]).key_shares(&[group]),
        |s| s.groups(&[group]),
    )
}

/// Sends a rewritten ClientHello to a fresh server and returns the server's
/// error and the alert it sent.
pub(crate) fn server_refuses(
    pair: Pair,
    change: impl FnOnce(&mut Vec<(u16, Vec<u8>)>),
) -> (Error, AlertDescription) {
    let (mut client, mut server, _) = connect(pair, 60);
    let hello = rewrite_client_hello(&client.take_output(), change);
    let error = server.receive(&hello, NOW).expect_err("refused");
    (error, alert(&server.take_output(), None))
}

/// Runs a handshake up to the server's first flight, lets `change` rewrite
/// it, and returns the client's error and its alert.
pub(crate) fn client_refuses(
    pair: Pair,
    change: impl FnOnce(&[u8], &Pair) -> Vec<u8>,
) -> (Error, AlertDescription) {
    let (mut client, mut server, pair) = connect(pair, 70);
    server
        .receive(&client.take_output(), NOW)
        .expect("server answers");
    let flight = change(&server.take_output(), &pair);
    let error = client.receive(&flight, NOW).expect_err("refused");
    let output = client.take_output();
    let suite = client.cipher_suite().unwrap_or(crate::tests::DEFAULT_SUITE);
    let alert = if records(&output).last().is_some_and(|(t, _)| *t == 23) {
        let secret = pair.server_log.secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET");
        alert(&output, Some((suite, &secret)))
    } else {
        alert(&output, None)
    };
    (error, alert)
}

pub(crate) fn server_handshake_secret(pair: &Pair) -> Vec<u8> {
    pair.server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET")
}

#[test]
fn a_flipped_finished_byte_is_decrypt_error() {
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, pair| {
        rewrite_flight(
            flight,
            crate::tests::DEFAULT_SUITE,
            &server_handshake_secret(pair),
            |messages| {
                let finished = messages.last_mut().expect("Finished");
                let last = finished.len() - 1;
                finished[last] ^= 1;
            },
        )
    });
    assert_eq!(
        refused,
        (Error::BadFinished, AlertDescription::DecryptError)
    );
}

#[test]
fn a_missing_certificate_verify_is_unexpected_message() {
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, pair| {
        rewrite_flight(
            flight,
            crate::tests::DEFAULT_SUITE,
            &server_handshake_secret(pair),
            |messages| {
                messages.retain(|message| message[0] != kind::CERTIFICATE_VERIFY);
            },
        )
    });
    assert_eq!(
        refused,
        (
            Error::UnexpectedMessage,
            AlertDescription::UnexpectedMessage
        )
    );
}

#[test]
fn a_certificate_verify_over_the_wrong_transcript_is_decrypt_error() {
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, pair| {
        rewrite_flight(
            flight,
            crate::tests::DEFAULT_SUITE,
            &server_handshake_secret(pair),
            |messages| {
                let index = messages
                    .iter()
                    .position(|message| message[0] == kind::CERTIFICATE_VERIFY)
                    .expect("CertificateVerify");
                let mut wrong = Transcript::new();
                wrong.add(b"another handshake");
                wrong.select(crate::tests::DEFAULT_SUITE).expect("selected");
                let content = certificate_verify_content(
                    Signer::Server,
                    wrong.hash().expect("hash").as_bytes(),
                );
                let key = ml_dsa_key(30);
                let signature = SignatureScheme::MlDsa44
                    .sign(&key, &content, &mut TestRng::new(5))
                    .expect("signs");
                messages[index] = crate::message::encode_certificate_verify(
                    SignatureScheme::MlDsa44.code(),
                    &signature,
                )
                .expect("encodes");
            },
        )
    });
    assert_eq!(
        refused,
        (Error::BadSignature, AlertDescription::DecryptError)
    );
}

#[test]
fn a_server_hello_with_an_unoffered_suite_is_illegal_parameter() {
    let pair = pair_with(
        ml_dsa_key(30),
        |c| c.cipher_suites(&[CipherSuite::Aes128GcmSha256]),
        |s| s,
    );
    let refused = client_refuses(pair, |flight, _| {
        rewrite_server_hello(flight, |hello| {
            hello.suite = CipherSuite::Aes256GcmSha384.code()
        })
    });
    assert_eq!(
        refused,
        (
            Error::UnofferedCipherSuite,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn a_server_hello_with_an_unoffered_group_is_illegal_parameter() {
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
        rewrite_server_hello(flight, |hello| {
            let at = find(&hello.extensions, extension::KEY_SHARE);
            hello.extensions[at].1[..2].copy_from_slice(&NamedGroup::X448.code().to_be_bytes());
        })
    });
    assert_eq!(
        refused,
        (Error::UnofferedGroup, AlertDescription::IllegalParameter)
    );
}

/// Replaces the key exchange of the ServerHello's share.
fn server_share(flight: &[u8], replace: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    rewrite_server_hello(flight, |hello| {
        let at = find(&hello.extensions, extension::KEY_SHARE);
        let data = &hello.extensions[at].1;
        let group = data[..2].to_vec();
        let mut share = data[4..].to_vec();
        replace(&mut share);
        let mut new = group;
        new.extend_from_slice(&(share.len() as u16).to_be_bytes());
        new.extend(share);
        hello.extensions[at].1 = new;
    })
}

#[test]
fn an_all_zero_x25519_result_is_illegal_parameter_both_ways() {
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
        server_share(flight, |share| share.fill(0))
    });
    assert_eq!(
        refused,
        (Error::InvalidKeyShare, AlertDescription::IllegalParameter)
    );
    let refused = server_refuses(single_group(NamedGroup::X25519), |extensions| {
        let at = find(extensions, extension::KEY_SHARE);
        let data = &mut extensions[at].1;
        let len = data.len();
        data[len - 32..].fill(0);
    });
    assert_eq!(
        refused,
        (Error::InvalidKeyShare, AlertDescription::IllegalParameter)
    );
}

#[test]
fn a_p256_point_off_the_curve_is_illegal_parameter_both_ways() {
    let refused = client_refuses(single_group(NamedGroup::Secp256r1), |flight, _| {
        server_share(flight, |share| share[64] ^= 1)
    });
    assert_eq!(
        refused,
        (Error::InvalidKeyShare, AlertDescription::IllegalParameter)
    );
    let refused = server_refuses(single_group(NamedGroup::Secp256r1), |extensions| {
        let at = find(extensions, extension::KEY_SHARE);
        let data = &mut extensions[at].1;
        let len = data.len();
        data[len - 1] ^= 1;
    });
    assert_eq!(
        refused,
        (Error::InvalidKeyShare, AlertDescription::IllegalParameter)
    );
}

#[test]
fn an_ml_kem_ciphertext_of_the_wrong_length_is_illegal_parameter() {
    for group in [
        NamedGroup::MlKem768,
        NamedGroup::X25519MlKem768,
        NamedGroup::SecP384r1MlKem1024,
    ] {
        let refused = client_refuses(single_group(group), |flight, _| {
            server_share(flight, |share| {
                share.pop();
            })
        });
        assert_eq!(
            refused,
            (Error::InvalidKeyShare, AlertDescription::IllegalParameter),
            "{group}"
        );
    }
}

#[test]
fn an_encapsulation_key_failing_the_modulus_check_is_illegal_parameter() {
    let refused = server_refuses(single_group(NamedGroup::MlKem768), |extensions| {
        let at = find(extensions, extension::KEY_SHARE);
        // The share's first coefficient becomes 0xfff, at least q.
        let data = &mut extensions[at].1;
        data[6] = 0xff;
        data[7] |= 0x0f;
    });
    assert_eq!(
        refused,
        (Error::InvalidKeyShare, AlertDescription::IllegalParameter)
    );
}

#[test]
fn a_key_share_outside_supported_groups_is_illegal_parameter() {
    let refused = server_refuses(single_group(NamedGroup::X25519), |extensions| {
        let at = find(extensions, extension::SUPPORTED_GROUPS);
        extensions[at].1 = alloc::vec![0, 2, 0, 0x17];
    });
    assert_eq!(
        refused,
        (Error::UnofferedGroup, AlertDescription::IllegalParameter)
    );
}

#[test]
fn two_shares_for_one_group_are_illegal_parameter() {
    let refused = server_refuses(single_group(NamedGroup::X25519), |extensions| {
        let at = find(extensions, extension::KEY_SHARE);
        let entry = extensions[at].1[2..].to_vec();
        let mut doubled = ((entry.len() * 2) as u16).to_be_bytes().to_vec();
        doubled.extend_from_slice(&entry);
        doubled.extend_from_slice(&entry);
        extensions[at].1 = doubled;
    });
    assert_eq!(
        refused,
        (Error::DuplicateKeyShare, AlertDescription::IllegalParameter)
    );
}

#[test]
fn a_duplicate_extension_is_illegal_parameter_both_ways() {
    let refused = server_refuses(single_group(NamedGroup::X25519), |extensions| {
        let at = find(extensions, extension::SIGNATURE_ALGORITHMS);
        let copy = extensions[at].clone();
        extensions.push(copy);
    });
    assert_eq!(
        refused,
        (
            Error::DuplicateExtension,
            AlertDescription::IllegalParameter
        )
    );
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
        rewrite_server_hello(flight, |hello| {
            let at = find(&hello.extensions, extension::SUPPORTED_VERSIONS);
            let copy = hello.extensions[at].clone();
            hello.extensions.push(copy);
        })
    });
    assert_eq!(
        refused,
        (
            Error::DuplicateExtension,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn an_unoffered_server_extension_is_unsupported_extension() {
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, pair| {
        rewrite_flight(
            flight,
            crate::tests::DEFAULT_SUITE,
            &server_handshake_secret(pair),
            |messages| {
                let mut w = Writer::new();
                w.u8(kind::ENCRYPTED_EXTENSIONS);
                w.vec24(|w| {
                    w.vec16(|w| {
                        extension::write(w, extension::ALPN, |w| {
                            extension::write_protocols(w, [&b"h2"[..]]);
                        });
                    });
                });
                messages[0] = w.finish().expect("encodes");
            },
        )
    });
    assert_eq!(
        refused,
        (
            Error::UnsolicitedExtension,
            AlertDescription::UnsupportedExtension
        )
    );
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
        rewrite_server_hello(flight, |hello| {
            hello
                .extensions
                .push((extension::PRE_SHARED_KEY, alloc::vec![0, 0]));
        })
    });
    assert_eq!(
        refused,
        (
            Error::UnsolicitedExtension,
            AlertDescription::UnsupportedExtension
        )
    );
}

#[test]
fn a_downgrade_sentinel_is_illegal_parameter() {
    for sentinel in DOWNGRADE_SENTINELS {
        let refused = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
            rewrite_server_hello(flight, |hello| {
                hello.random[24..].copy_from_slice(&sentinel);
                hello.extensions.clear();
            })
        });
        assert_eq!(
            refused,
            (Error::Downgrade, AlertDescription::IllegalParameter)
        );
    }
    // A client of TLS 1.3 alone takes no ServerHello without
    // supported_versions; one that offers TLS 1.2 too reads it as TLS 1.2,
    // whose echo of the client's session id would resume a session the
    // client never offered.
    let tls13_only = pair_with(
        ml_dsa_key(30),
        |c| {
            c.groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
                .protocol_versions(&[crate::ProtocolVersion::Tls13])
        },
        |s| s.groups(&[NamedGroup::X25519]),
    );
    let refused = client_refuses(tls13_only, |flight, _| {
        rewrite_server_hello(flight, |hello| hello.extensions.clear())
    });
    assert_eq!(
        refused,
        (Error::NoCommonVersion, AlertDescription::ProtocolVersion)
    );
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
        rewrite_server_hello(flight, |hello| hello.extensions.clear())
    });
    assert_eq!(
        refused,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
}

#[test]
fn a_second_hello_retry_request_is_unexpected_message() {
    let pair = pair_with(ml_dsa_key(30), |c| c, |s| s.hello_retry_cookie(true));
    let (mut client, mut server, _) = connect(pair, 80);
    server.receive(&client.take_output(), NOW).expect("retry");
    let retry = server.take_output();
    client.receive(&retry, NOW).expect("second ClientHello");
    let _ = client.take_output();
    let only_hrr: Vec<u8> = {
        let records = records(&retry);
        record(records[0].0, &records[0].1)
    };
    let error = client.receive(&only_hrr, NOW).expect_err("refused");
    assert_eq!(
        (error, alert(&client.take_output(), None)),
        (
            Error::UnexpectedMessage,
            AlertDescription::UnexpectedMessage
        )
    );
}

#[test]
fn a_hello_retry_request_that_changes_nothing_is_illegal_parameter() {
    let pair = single_group(NamedGroup::X25519);
    let refused = client_refuses(pair, |flight, _| {
        rewrite_server_hello(flight, |hello| {
            hello.random = crate::message::HELLO_RETRY_RANDOM;
            let at = find(&hello.extensions, extension::KEY_SHARE);
            hello.extensions[at].1 = NamedGroup::X25519.code().to_be_bytes().to_vec();
        })
    });
    assert_eq!(
        refused,
        (
            Error::HelloRetryUnchanged,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn a_flipped_client_finished_byte_is_decrypt_error() {
    let (mut client, mut server, pair) = connect(single_group(NamedGroup::X25519), 90);
    server.receive(&client.take_output(), NOW).expect("flight");
    client
        .receive(&server.take_output(), NOW)
        .expect("finishes");
    let secret = pair.client_log.secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET");
    let flight = rewrite_flight(
        &client.take_output(),
        crate::tests::DEFAULT_SUITE,
        &secret,
        |messages| {
            let last = messages[0].len() - 1;
            messages[0][last] ^= 1;
        },
    );
    let error = server.receive(&flight, NOW).expect_err("refused");
    let secret = pair.server_log.secret("SERVER_TRAFFIC_SECRET_0");
    assert_eq!(
        (
            error,
            alert(
                &server.take_output(),
                Some((crate::tests::DEFAULT_SUITE, &secret))
            )
        ),
        (Error::BadFinished, AlertDescription::DecryptError)
    );
}

#[test]
fn a_client_hello_without_tls_1_3_is_protocol_version() {
    let tls13_only = pair_with(
        ml_dsa_key(30),
        |c| {
            c.groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| {
            s.groups(&[NamedGroup::X25519])
                .protocol_versions(&[crate::ProtocolVersion::Tls13])
        },
    );
    let refused = server_refuses(tls13_only, |extensions| {
        let at = find(extensions, extension::SUPPORTED_VERSIONS);
        extensions[at].1 = alloc::vec![2, 3, 3];
    });
    assert_eq!(
        refused,
        (Error::NoCommonVersion, AlertDescription::ProtocolVersion)
    );
}

#[test]
fn a_compression_method_other_than_null_is_illegal_parameter() {
    let (mut client, mut server, _) = connect(single_group(NamedGroup::X25519), 100);
    let hello = rewrite_client_hello_parts(&client.take_output(), |hello| {
        hello.compression = alloc::vec![1, 0];
    });
    let error = server.receive(&hello, NOW).expect_err("refused");
    assert_eq!(
        (error, alert(&server.take_output(), None)),
        (
            Error::InvalidLegacyField,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn a_client_hello_without_signature_algorithms_is_missing_extension() {
    let refused = server_refuses(single_group(NamedGroup::X25519), |extensions| {
        extensions.retain(|(code, _)| *code != extension::SIGNATURE_ALGORITHMS);
    });
    assert_eq!(
        refused,
        (Error::MissingExtension, AlertDescription::MissingExtension)
    );
}

#[test]
fn no_common_group_is_handshake_failure() {
    let pair = pair_with(
        ml_dsa_key(30),
        |c| {
            c.groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::X448]),
    );
    let (mut client, mut server, _) = connect(pair, 110);
    assert_eq!(pump(&mut client, &mut server), Err(Error::NoCommonGroup));
}

#[test]
fn an_untrusted_certificate_is_unknown_ca() {
    let (_, other) = identity(ml_dsa_key(31), 9);
    let (certified, _) = identity(ml_dsa_key(32), 1);
    let client = ClientConfig::builder(other).build().expect("config");
    let server = ServerConfig::builder(alloc::vec![certified])
        .build()
        .expect("config");
    let mut client = Connection::client(
        alloc::sync::Arc::new(client),
        alloc::boxed::Box::new(TestRng::new(1)),
        NOW,
    )
    .expect("starts");
    let mut server = Connection::server(
        alloc::sync::Arc::new(server),
        alloc::boxed::Box::new(TestRng::new(2)),
    );
    assert_eq!(pump(&mut client, &mut server), Err(Error::UnknownCa));
}

#[test]
fn a_known_extension_in_the_wrong_message_is_illegal_parameter() {
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, pair| {
        rewrite_flight(
            flight,
            crate::tests::DEFAULT_SUITE,
            &server_handshake_secret(pair),
            |messages| {
                let mut w = Writer::new();
                w.u8(kind::ENCRYPTED_EXTENSIONS);
                w.vec24(|w| {
                    w.vec16(|w| {
                        extension::write(w, extension::KEY_SHARE, |w| w.u16(29));
                    });
                });
                messages[0] = w.finish().expect("encodes");
            },
        )
    });
    assert_eq!(
        refused,
        (
            Error::MisplacedExtension,
            AlertDescription::IllegalParameter
        )
    );
    let _ = Carrier::ClientHello;
}

#[test]
fn a_client_hello_offering_tls_1_3_is_answered_whatever_its_legacy_version() {
    // §4.3.1: with supported_versions present, a server does not use
    // legacy_version to negotiate; both oracles answer each of these.
    for version in [0x0301, 0x0302, 0x0304] {
        let (mut client, mut server, _) = connect(single_group(NamedGroup::X25519), 130);
        let hello = rewrite_client_hello_parts(&client.take_output(), |hello| {
            hello.legacy_version = version;
        });
        server
            .receive(&hello, NOW)
            .unwrap_or_else(|error| panic!("{version:04x}: {error:?}"));
        assert_eq!(server.group(), Some(NamedGroup::X25519), "{version:04x}");
    }
}

#[test]
fn a_client_takes_the_version_from_supported_versions_alone() {
    // §4.3.1: with supported_versions present, a client ignores
    // ServerHello.legacy_version.
    for version in [0x0301, 0x0304] {
        let (mut client, mut server, _) = connect(single_group(NamedGroup::X25519), 131);
        server.receive(&client.take_output(), NOW).expect("flight");
        let server_hello = record(22, &records(&server.take_output())[0].1);
        let server_hello = rewrite_server_hello(&server_hello, |hello| {
            hello.legacy_version = version;
        });
        client
            .receive(&server_hello, NOW)
            .unwrap_or_else(|error| panic!("{version:04x}: {error:?}"));
        assert_eq!(client.group(), Some(NamedGroup::X25519), "{version:04x}");
    }
}

/// A well-formed `pre_shared_key` offer: one identity, one binder.
pub(crate) fn psk_offer() -> (u16, Vec<u8>) {
    let mut offer = alloc::vec![0, 7, 0, 1, b'a', 0, 0, 0, 0, 0, 33, 32];
    offer.extend([0; 32]);
    (extension::PRE_SHARED_KEY, offer)
}

#[test]
fn a_pre_shared_key_without_psk_key_exchange_modes_is_missing_extension() {
    let refused = server_refuses(single_group(NamedGroup::X25519), |extensions| {
        extensions.push(psk_offer());
    });
    assert_eq!(
        refused,
        (Error::MissingExtension, AlertDescription::MissingExtension)
    );
    // With the modes, the server passes over the offer.
    let (mut client, mut server, _) = connect(single_group(NamedGroup::X25519), 132);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        extensions.push((extension::PSK_KEY_EXCHANGE_MODES, alloc::vec![1, 1]));
        extensions.push(psk_offer());
    });
    server.receive(&hello, NOW).expect("answered");
    assert_eq!(server.group(), Some(NamedGroup::X25519));
}

#[test]
fn early_data_without_a_pre_shared_key_is_passed_over() {
    // A client offers early data only with a PSK (§4.3.10), and with no PSK
    // it has no key for 0-RTT records; both oracles answer as if the
    // extension were not there.
    let (mut client, mut server, _) = connect(single_group(NamedGroup::X25519), 133);
    let hello = rewrite_client_hello(&client.take_output(), |extensions| {
        extensions.push((extension::EARLY_DATA, Vec::new()));
    });
    server.receive(&hello, NOW).expect("answered");
    let reply = server.take_output();
    assert_ne!(
        &reply[11..43],
        &crate::message::HELLO_RETRY_RANDOM,
        "a ServerHello, not a HelloRetryRequest"
    );
    assert!(!server.hello_retried());
    assert_eq!(server.group(), Some(NamedGroup::X25519));
}

/// `msg_type` with `body` as a whole handshake message.
pub(crate) fn message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    crate::message::encode(msg_type, |w| w.bytes(body)).expect("encodes")
}

/// Rewrites the server's encrypted flight with `change`, for a client of
/// `pair`.
pub(crate) fn server_flight_refused(
    pair: Pair,
    change: impl FnOnce(&mut Vec<Vec<u8>>),
) -> (Error, AlertDescription) {
    client_refuses(pair, |flight, pair| {
        rewrite_flight(
            flight,
            crate::tests::DEFAULT_SUITE,
            &server_handshake_secret(pair),
            change,
        )
    })
}

#[test]
fn a_server_hello_selecting_another_version_or_session_id_is_illegal_parameter() {
    let version = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
        rewrite_server_hello(flight, |hello| {
            let at = find(&hello.extensions, extension::SUPPORTED_VERSIONS);
            hello.extensions[at].1 = alloc::vec![3, 3];
        })
    });
    assert_eq!(
        version,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
    let session_id = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
        rewrite_server_hello(flight, |hello| hello.session_id[0] ^= 1)
    });
    assert_eq!(
        session_id,
        (
            Error::InvalidLegacyField,
            AlertDescription::IllegalParameter
        )
    );
}

#[test]
fn encrypted_extensions_with_an_unoffered_protocol_or_a_server_name_are_refused() {
    let alpn = pair_with(
        ml_dsa_key(30),
        |c| c.alpn_protocols(&[b"h2", b"http/1.1"]),
        |s| s.alpn_protocols(&[b"h2"]),
    );
    let refused = server_flight_refused(alpn, |messages| {
        let mut w = Writer::new();
        w.vec16(|w| {
            extension::write(w, extension::ALPN, |w| {
                extension::write_protocols(w, [&b"spdy/3"[..]]);
            });
        });
        messages[0] = message(kind::ENCRYPTED_EXTENSIONS, &w.finish().expect("encodes"));
    });
    assert_eq!(
        refused,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
    // The server's server_name, which the client offered, is empty.
    let named = pair_with(ml_dsa_key(30), |c| c.server_name("example.com"), |s| s);
    let refused = server_flight_refused(named, |messages| {
        let mut w = Writer::new();
        w.vec16(|w| extension::write(w, extension::SERVER_NAME, |w| w.u16(0)));
        messages[0] = message(kind::ENCRYPTED_EXTENSIONS, &w.finish().expect("encodes"));
    });
    assert_eq!(refused, (Error::DecodeError, AlertDescription::DecodeError));
}

#[test]
fn a_server_certificate_with_a_context_no_entries_or_unoffered_extensions_is_refused() {
    let context = server_flight_refused(single_group(NamedGroup::X25519), |messages| {
        let mut body = alloc::vec![1, 7];
        body.extend_from_slice(&messages[1][5..]);
        messages[1] = message(kind::CERTIFICATE, &body);
    });
    assert_eq!(
        context,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
    let empty = server_flight_refused(single_group(NamedGroup::X25519), |messages| {
        messages[1] =
            crate::message::encode_certificate(&[], core::iter::empty(), &[]).expect("encodes");
    });
    assert_eq!(empty, (Error::DecodeError, AlertDescription::DecodeError));
    // status_request may sit in a Certificate entry, but the client did not
    // offer it.
    let extension = server_flight_refused(single_group(NamedGroup::X25519), |messages| {
        let certificate =
            crate::message::CertificateMessage::decode(&messages[1][4..]).expect("decodes");
        let der = certificate.entries[0].cert_data.to_vec();
        let mut w = Writer::new();
        w.vec8(|_| {});
        w.vec24(|w| {
            w.vec24(|w| w.bytes(&der));
            w.vec16(|w| extension::write(w, 5, |_| {}));
        });
        messages[1] = message(kind::CERTIFICATE, &w.finish().expect("encodes"));
    });
    assert_eq!(
        extension,
        (
            Error::UnsolicitedExtension,
            AlertDescription::UnsupportedExtension
        )
    );
}

/// A client that has a certificate, against a server that requires one.
fn client_auth_pair() -> Pair {
    let (certified, verifier) = identity(ml_dsa_key(33), 2);
    pair_with(
        ml_dsa_key(30),
        |c| {
            c.groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
                .client_certificate(certified)
        },
        |s| {
            s.groups(&[NamedGroup::X25519])
                .client_auth(crate::ClientAuth::Required(verifier))
        },
    )
}

#[test]
fn a_certificate_request_with_a_context_is_illegal_parameter() {
    // Outside post-handshake authentication, its context is empty (§4.4.2.1).
    let refused = server_flight_refused(client_auth_pair(), |messages| {
        let mut body = alloc::vec![1, 7];
        body.extend_from_slice(&messages[1][5..]);
        messages[1] = message(kind::CERTIFICATE_REQUEST, &body);
    });
    assert_eq!(
        refused,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
}

#[test]
fn a_client_certificate_with_a_context_is_illegal_parameter() {
    let (mut client, mut server, pair) = connect(client_auth_pair(), 150);
    server.receive(&client.take_output(), NOW).expect("flight");
    client
        .receive(&server.take_output(), NOW)
        .expect("second flight");
    let secret = pair.client_log.secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET");
    let flight = rewrite_flight(
        &client.take_output(),
        crate::tests::DEFAULT_SUITE,
        &secret,
        |messages| {
            let mut body = alloc::vec![1, 7];
            body.extend_from_slice(&messages[0][5..]);
            messages[0] = message(kind::CERTIFICATE, &body);
        },
    );
    let error = server.receive(&flight, NOW).expect_err("refused");
    let secret = pair.server_log.secret("SERVER_TRAFFIC_SECRET_0");
    assert_eq!(
        (
            error,
            alert(
                &server.take_output(),
                Some((crate::tests::DEFAULT_SUITE, &secret))
            )
        ),
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
}

#[test]
fn a_pre_shared_key_before_another_extension_is_illegal_parameter() {
    // §4.3.11: it comes last.
    let refused = server_refuses(single_group(NamedGroup::X25519), |extensions| {
        extensions.push((extension::PSK_KEY_EXCHANGE_MODES, alloc::vec![1, 1]));
        extensions.insert(0, psk_offer());
    });
    assert_eq!(
        refused,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
}

/// A server takes a ClientHello first: both oracles answer any alert
/// before it, warning or fatal, user_canceled or another, with
/// unexpected_message.
#[test]
fn an_alert_before_the_client_hello_is_unexpected_message() {
    for alert in [[2, 90], [1, 90], [2, 40], [1, 0]] {
        let pair = pair_with(ml_dsa_key(40), |c| c, |s| s);
        let (mut client, mut server, _) = connect(pair, 10);
        let mut bytes = record(21, &alert);
        bytes.extend_from_slice(&client.take_output());
        assert_eq!(
            server.receive(&bytes, NOW),
            Err(Error::UnexpectedMessage),
            "{alert:?}"
        );
        assert_eq!(
            records(&server.take_output()),
            [(21, alloc::vec![2, 10])],
            "{alert:?}"
        );
    }
}

/// In TLS 1.3 user_canceled is a closure alert, whatever its level (RFC
/// 9846 §6.1), and the handshake goes on past it; both oracles pass over
/// four in a row and refuse the fifth, as they count TLS 1.2's warnings.
#[test]
fn user_canceled_is_passed_over_four_times_in_a_row_in_tls_1_3() {
    for (count, refused) in [(4, false), (5, true)] {
        let pair = pair_with(ml_dsa_key(40), |c| c, |s| s);
        let (mut client, mut server, _) = connect(pair, 12);
        let mut bytes = client.take_output();
        for level in [2, 1, 2, 1, 2].into_iter().take(count) {
            bytes.extend(record(21, &[level, 90]));
        }
        let result = server.receive(&bytes, NOW);
        if refused {
            assert_eq!(result, Err(Error::UnexpectedMessage));
        } else {
            result.expect("passed over");
            pump(&mut client, &mut server).expect("handshake");
            assert!(server.is_connected());
        }
    }
    // Between a HelloRetryRequest and the second ClientHello too, as both
    // oracles pass it over there.
    let pair = pair_with(
        ml_dsa_key(40),
        |c| c.key_shares(&[NamedGroup::X25519]),
        |s| s.groups(&[NamedGroup::Secp256r1]),
    );
    let (mut client, mut server, _) = connect(pair, 14);
    server
        .receive(&client.take_output(), NOW)
        .expect("a HelloRetryRequest");
    client
        .receive(&server.take_output(), NOW)
        .expect("a second ClientHello");
    let mut bytes = record(21, &[2, 90]);
    bytes.extend(client.take_output());
    server.receive(&bytes, NOW).expect("passed over");
    pump(&mut client, &mut server).expect("handshake");
    assert!(server.hello_retried() && server.is_connected());
}

/// A peer of another protocol, such as an HTTP client sending its request
/// to a server, or an HTTP server answering a client's ClientHello, is
/// refused at its first five bytes with no alert, as both oracles send
/// none: it would not read one.
#[test]
fn a_peer_that_does_not_speak_tls_gets_no_alert() {
    let pair = pair_with(ml_dsa_key(40), |c| c, |s| s);
    let (mut client, mut server, _) = connect(pair, 16);
    assert_eq!(server.receive(b"GET /", NOW), Err(Error::NotTls));
    assert!(server.take_output().is_empty());
    assert!(!client.take_output().is_empty(), "a ClientHello");
    assert_eq!(client.receive(b"HTTP/", NOW), Err(Error::NotTls));
    assert!(client.take_output().is_empty());
}

/// After the peer's first record, bytes that start no TLS record, an HTTP
/// request or an alert of version 4.3, are refused with an alert, as both
/// oracles refuse them: unexpected_message in TLS 1.3 for a record of a
/// type the side does not take, decode_error for one it takes (a server's
/// alert in the clear during the handshake), and protocol_version in TLS
/// 1.2. The peer reads that alert.
#[test]
fn bytes_that_are_not_tls_after_the_first_record_get_an_alert() {
    let http: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
    let version_4: &[u8] = &[21, 4, 3, 0, 2, 2, 42];
    for (version, error, alert) in [
        (
            ProtocolVersion::Tls13,
            Error::UnexpectedRecord,
            AlertDescription::UnexpectedMessage,
        ),
        (
            ProtocolVersion::Tls12,
            Error::RecordVersion,
            AlertDescription::ProtocolVersion,
        ),
    ] {
        let pair = || {
            pair_with(
                p256_key(41),
                |c| c.protocol_versions(&[version]),
                |s| s.protocol_versions(&[version]),
            )
        };
        for bytes in [http, version_4] {
            for to_server in [true, false] {
                let (mut client, mut server, _) = connect(pair(), 18);
                pump(&mut client, &mut server).expect("handshake");
                let (side, peer) = if to_server {
                    (&mut server, &mut client)
                } else {
                    (&mut client, &mut server)
                };
                let case = format!("{version:?} {bytes:02x?} to the server: {to_server}");
                assert_eq!(side.receive(bytes, NOW), Err(error), "{case}");
                assert_eq!(
                    peer.receive(&side.take_output(), NOW),
                    Err(Error::PeerAlert(alert)),
                    "{case}"
                );
            }
            // During the handshake: a server that has read the ClientHello.
            // A TLS 1.3 server takes an alert in the clear there, so it
            // refuses one of version 4.3 for its version, as both oracles
            // do.
            let (error, alert) = if version == ProtocolVersion::Tls13 && bytes == version_4 {
                (Error::LegacyRecordVersion, AlertDescription::DecodeError)
            } else {
                (error, alert)
            };
            let (mut client, mut server, _) = connect(pair(), 19);
            server.receive(&client.take_output(), NOW).expect("hello");
            let flight = server.take_output();
            assert_eq!(server.receive(bytes, NOW), Err(error), "{version:?}");
            let refused = [flight, server.take_output()].concat();
            assert_eq!(
                client.receive(&refused, NOW),
                Err(Error::PeerAlert(alert)),
                "{version:?}"
            );
        }
    }
}
