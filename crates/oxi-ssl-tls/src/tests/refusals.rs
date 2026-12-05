//! Refusals: a peer built from this crate's own codec sends a broken
//! message, and the other side must refuse it with the right error and
//! send the alert that error names.
//!
//! The broken messages are made by rewriting what a real client or server
//! of this crate sent: a plaintext hello is decoded and encoded again with
//! a change, and an encrypted flight is opened with the secret from the
//! sender's key log, changed, and sealed again under the same key.

use alloc::vec::Vec;

use super::{NOW, Pair, connect, identity, ml_dsa_key, pair_with, pump};
use crate::codec::Writer;
use crate::extension::{self, Carrier, Extensions};
use crate::message::{ClientHello, DOWNGRADE_SENTINELS, ServerHello, kind};
use crate::signature::{Signer, certificate_verify_content};
use crate::test_support::TestRng;
use crate::{
    AlertDescription, CipherSuite, ClientConfig, Connection, ContentType, Deframer, Error,
    HandshakeReassembler, NamedGroup, Opener, Sealer, ServerConfig, SignatureScheme, TrafficSecret,
    Transcript,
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

fn record(content_type: u8, fragment: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![content_type, 3, 3];
    out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    out.extend_from_slice(fragment);
    out
}

fn messages(bytes: &[u8]) -> Vec<Vec<u8>> {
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
    rewrite_client_hello_fields(bytes, |_, extensions| change(extensions))
}

/// Rewrites the compression methods and extensions of a ClientHello.
fn rewrite_client_hello_fields(
    bytes: &[u8],
    change: impl FnOnce(&mut Vec<u8>, &mut Vec<(u16, Vec<u8>)>),
) -> Vec<u8> {
    let records = records(bytes);
    let message = &records[0].1;
    let hello = ClientHello::decode(&message[4..]).expect("a ClientHello");
    let mut extensions = owned(
        hello.extensions.as_ref().expect("extensions"),
        client_hello_block(&message[4..]),
    );
    let mut compression = hello.compression_methods.to_vec();
    change(&mut compression, &mut extensions);
    let mut w = Writer::new();
    w.u8(kind::CLIENT_HELLO);
    w.vec24(|w| {
        w.u16(hello.legacy_version);
        w.bytes(&hello.random);
        w.vec8(|w| w.bytes(hello.session_id));
        w.vec16(|w| {
            for suite in hello.cipher_suites.iter() {
                w.u16(suite);
            }
        });
        w.vec8(|w| w.bytes(&compression));
        write_extensions(w, &extensions);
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
struct ServerHelloParts {
    random: [u8; 32],
    session_id: Vec<u8>,
    suite: u16,
    extensions: Vec<(u16, Vec<u8>)>,
}

/// Rewrites the ServerHello that starts `bytes`, keeping the records after
/// it.
fn rewrite_server_hello(bytes: &[u8], change: impl FnOnce(&mut ServerHelloParts)) -> Vec<u8> {
    let records = records(bytes);
    let message = &records[0].1;
    let hello = ServerHello::decode(&message[4..]).expect("a ServerHello");
    let block =
        &message[message.len() - hello.extensions.as_ref().map_or(0, |_| block_len(message))..];
    let mut parts = ServerHelloParts {
        random: hello.random,
        session_id: hello.session_id_echo.to_vec(),
        suite: hello.cipher_suite,
        extensions: owned(&Extensions::default(), block),
    };
    change(&mut parts);
    let mut w = Writer::new();
    w.u8(kind::SERVER_HELLO);
    w.vec24(|w| {
        w.u16(0x0303);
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
fn rewrite_flight(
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
fn alert(bytes: &[u8], protected: Option<(CipherSuite, &[u8])>) -> AlertDescription {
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

fn find(extensions: &[(u16, Vec<u8>)], code: u16) -> usize {
    extensions
        .iter()
        .position(|(seen, _)| *seen == code)
        .expect("extension present")
}

/// A client offering only `group`, against a server accepting it.
fn single_group(group: NamedGroup) -> Pair {
    pair_with(
        ml_dsa_key(30),
        |c| c.groups(&[group]).key_shares(&[group]),
        |s| s.groups(&[group]),
    )
}

/// Sends a rewritten ClientHello to a fresh server and returns the server's
/// error and the alert it sent.
fn server_refuses(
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
fn client_refuses(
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
    let suite = client
        .cipher_suite()
        .unwrap_or(CipherSuite::Aes256GcmSha384);
    let alert = if records(&output).last().is_some_and(|(t, _)| *t == 23) {
        let secret = pair.client_log.secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET");
        alert(&output, Some((suite, &secret)))
    } else {
        alert(&output, None)
    };
    (error, alert)
}

fn server_handshake_secret(pair: &Pair) -> Vec<u8> {
    pair.server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET")
}

#[test]
fn a_flipped_finished_byte_is_decrypt_error() {
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, pair| {
        rewrite_flight(
            flight,
            CipherSuite::Aes256GcmSha384,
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
            CipherSuite::Aes256GcmSha384,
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
            CipherSuite::Aes256GcmSha384,
            &server_handshake_secret(pair),
            |messages| {
                let index = messages
                    .iter()
                    .position(|message| message[0] == kind::CERTIFICATE_VERIFY)
                    .expect("CertificateVerify");
                let mut wrong = Transcript::new();
                wrong.add(b"another handshake");
                wrong
                    .select(CipherSuite::Aes256GcmSha384)
                    .expect("selected");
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
            CipherSuite::Aes256GcmSha384,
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
    let refused = client_refuses(single_group(NamedGroup::X25519), |flight, _| {
        rewrite_server_hello(flight, |hello| hello.extensions.clear())
    });
    assert_eq!(
        refused,
        (Error::NoCommonVersion, AlertDescription::ProtocolVersion)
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
        CipherSuite::Aes256GcmSha384,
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
                Some((CipherSuite::Aes256GcmSha384, &secret))
            )
        ),
        (Error::BadFinished, AlertDescription::DecryptError)
    );
}

#[test]
fn a_client_hello_without_tls_1_3_is_protocol_version() {
    let refused = server_refuses(single_group(NamedGroup::X25519), |extensions| {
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
    let hello = rewrite_client_hello_fields(&client.take_output(), |compression, _| {
        *compression = alloc::vec![1, 0];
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
            CipherSuite::Aes256GcmSha384,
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
