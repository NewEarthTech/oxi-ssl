//! Post-handshake client authentication (RFC 9846 §4.6.2, §4.7.2): a
//! CertificateRequest after the handshake, the client's answer, and each
//! check the server runs on it, with the verifier rules of the handshake.

use alloc::vec::Vec;

use super::refusals::{messages, records, rewrite_flight};
use super::resumption::{resumable, run};
use super::{NOW, Pair, identity, ml_dsa_key, pair_with, pump};
use crate::message::kind;
use crate::{
    AlertDescription, CipherSuite, ClientAuth, ContentType, Error, Opener, Sealer, SignatureScheme,
    TrafficSecret,
};

const SUITE: CipherSuite = crate::tests::DEFAULT_SUITE;

/// A pair whose client offers post-handshake authentication with an
/// ML-DSA-44 certificate (or none) and whose server checks it, `required`
/// or not, with a verifier that trusts `trusted`'s certificate.
fn pha_pair(required: bool, client_certificate: bool, trusted: u8) -> Pair {
    let (certified, _) = identity(ml_dsa_key(60), 6);
    let (_, verifier) = identity(ml_dsa_key(trusted), 6);
    let auth = if required {
        ClientAuth::Required(verifier)
    } else {
        ClientAuth::Optional(verifier)
    };
    pair_with(
        ml_dsa_key(61),
        move |c| {
            let c = c.post_handshake_auth(true);
            if client_certificate {
                c.client_certificate(certified)
            } else {
                c
            }
        },
        move |s| s.post_handshake_auth(auth).num_tickets(0),
    )
}

fn connected(pair: &Pair, seed: u64) -> (crate::Connection, crate::Connection) {
    let (mut client, mut server) = super::resumption::session(pair, seed);
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected() && server.is_connected());
    (client, server)
}

#[test]
fn a_server_asks_for_a_certificate_after_the_handshake_and_gets_one() {
    let pair = pha_pair(true, true, 60);
    let (mut client, mut server) = connected(&pair, 700);
    assert!(server.peer_certificates().is_empty());
    assert_eq!(client.requested_signature_schemes(), None);
    server.request_client_certificate().expect("asks");
    pump(&mut client, &mut server).expect("answers");
    let codes: Vec<u16> = crate::config::DEFAULT_SCHEMES
        .iter()
        .map(|scheme| scheme.code())
        .collect();
    assert_eq!(client.requested_signature_schemes(), Some(&codes[..]));
    assert_eq!(server.peer_certificates().len(), 1);
    assert_eq!(
        server.peer_signature_scheme(),
        Some(SignatureScheme::MlDsa44)
    );
    assert_eq!(client.signature_scheme(), Some(SignatureScheme::MlDsa44));
    // A second request, after a KeyUpdate, works the same way: the
    // Finished comes from the current traffic secret (§4.5).
    client.update_keys(true).expect("updates");
    pump(&mut client, &mut server).expect("updated");
    server.request_client_certificate().expect("asks again");
    pump(&mut client, &mut server).expect("answers again");
    client.send(b"still here").expect("sends");
    pump(&mut client, &mut server).expect("delivers");
    let mut buf = [0u8; 16];
    let read = server.read(&mut buf);
    assert_eq!(&buf[..read], b"still here");
}

#[test]
fn the_server_sends_new_tickets_after_post_handshake_authentication() {
    let (certified, verifier) = identity(ml_dsa_key(62), 7);
    let (pair, store) = resumable(
        |c| c.post_handshake_auth(true).client_certificate(certified),
        |s| s.post_handshake_auth(ClientAuth::Required(verifier)),
    );
    let (mut client, mut server) = run(&pair, 710);
    assert_eq!(store.len(), 2);
    server.request_client_certificate().expect("asks");
    pump(&mut client, &mut server).expect("answers");
    assert_eq!(store.len(), 4, "two more tickets, as OpenSSL sends");
}

#[test]
fn a_client_that_did_not_offer_cannot_be_asked() {
    let (_, verifier) = identity(ml_dsa_key(60), 6);
    let pair = pair_with(
        ml_dsa_key(61),
        |c| c,
        |s| s.post_handshake_auth(ClientAuth::Optional(verifier)),
    );
    let (mut client, mut server) = connected(&pair, 720);
    assert_eq!(
        server.request_client_certificate(),
        Err(Error::PostHandshakeAuthUnavailable)
    );
    assert!(server.is_connected(), "the connection goes on");
    // Nor can a server without a post-handshake verifier, nor a client.
    let pair = pair_with(ml_dsa_key(61), |c| c.post_handshake_auth(true), |s| s);
    let (mut client2, mut server2) = connected(&pair, 730);
    assert_eq!(
        server2.request_client_certificate(),
        Err(Error::PostHandshakeAuthUnavailable)
    );
    assert_eq!(
        client2.request_client_certificate(),
        Err(Error::PostHandshakeAuthUnavailable)
    );
    client.send(b"x").expect("sends");
}

#[test]
fn one_request_at_a_time() {
    let pair = pha_pair(true, true, 60);
    let (_, mut server) = connected(&pair, 740);
    server.request_client_certificate().expect("asks");
    assert_eq!(
        server.request_client_certificate(),
        Err(Error::PostHandshakeAuthUnavailable)
    );
}

#[test]
fn an_empty_answer_is_certificate_required_or_unauthenticated() {
    for required in [true, false] {
        let pair = pha_pair(required, false, 60);
        let (mut client, mut server) = connected(&pair, 750);
        server.request_client_certificate().expect("asks");
        let result = pump(&mut client, &mut server);
        if required {
            assert_eq!(result, Err(Error::CertificateRequired));
        } else {
            assert_eq!(result, Ok(()));
            assert!(server.peer_certificates().is_empty());
            assert!(server.is_connected());
        }
    }
}

#[test]
fn an_untrusted_client_chain_after_the_handshake_is_unknown_ca() {
    let pair = pha_pair(true, true, 63);
    let (mut client, mut server) = connected(&pair, 760);
    server.request_client_certificate().expect("asks");
    assert_eq!(pump(&mut client, &mut server), Err(Error::UnknownCa));
}

/// Runs a request, lets `change` rewrite the client's answer, opened under
/// its application traffic secret, and returns the server's error and its
/// alert.
fn broken_answer(seed: u64, change: impl FnOnce(&mut Vec<Vec<u8>>)) -> (Error, AlertDescription) {
    let pair = pha_pair(true, true, 60);
    let (mut client, mut server) = connected(&pair, seed);
    server.request_client_certificate().expect("asks");
    client
        .receive(&server.take_output(), NOW)
        .expect("client answers");
    let secret = pair.client_log.secret("CLIENT_TRAFFIC_SECRET_0");
    let answer = rewrite_flight(&client.take_output(), SUITE, &secret, change);
    let error = server.receive(&answer, NOW).expect_err("refused");
    let server_secret = pair.server_log.secret("SERVER_TRAFFIC_SECRET_0");
    let alert = server_alert(&server.take_output(), &server_secret);
    (error, alert)
}

/// The alert in `bytes`, the second record the server sealed under its
/// application key (after its CertificateRequest).
fn server_alert(bytes: &[u8], secret: &[u8]) -> AlertDescription {
    let mut opener = Opener::new(
        TrafficSecret::from_bytes(SUITE, secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    let mut skipped = Vec::new();
    let mut sealer = Sealer::new(
        TrafficSecret::from_bytes(SUITE, secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    let _ = sealer.seal(ContentType::Handshake, b"x", 0, &mut skipped);
    let mut deframer = crate::Deframer::new();
    deframer.push(&skipped);
    let first = deframer.next_record().expect("record").expect("whole");
    opener.open(first).expect("opens");
    let mut deframer = crate::Deframer::new();
    deframer.push(bytes);
    let record = deframer.next_record().expect("record").expect("whole");
    let opened = opener.open(record).expect("opens");
    assert_eq!(opened.content_type, ContentType::Alert);
    AlertDescription::from_code(opened.content[1])
}

#[test]
fn an_answer_with_another_context_is_illegal_parameter() {
    let refused = broken_answer(770, |messages| {
        assert_eq!(messages[0][0], kind::CERTIFICATE);
        messages[0][5] ^= 1;
    });
    assert_eq!(
        refused,
        (Error::IllegalParameter, AlertDescription::IllegalParameter)
    );
}

#[test]
fn a_broken_certificate_verify_or_finished_after_the_handshake_is_decrypt_error() {
    let refused = broken_answer(780, |messages| {
        assert_eq!(messages[1][0], kind::CERTIFICATE_VERIFY);
        let last = messages[1].len() - 1;
        messages[1][last] ^= 1;
    });
    assert_eq!(
        refused,
        (Error::BadSignature, AlertDescription::DecryptError)
    );
    let refused = broken_answer(790, |messages| {
        assert_eq!(messages[2][0], kind::FINISHED);
        messages[2][4] ^= 1;
    });
    assert_eq!(
        refused,
        (Error::BadFinished, AlertDescription::DecryptError)
    );
}

#[test]
fn a_missing_certificate_verify_is_unexpected_message() {
    let refused = broken_answer(800, |messages| {
        messages.remove(1);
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
fn application_data_inside_the_answer_is_unexpected_message() {
    let pair = pha_pair(true, true, 60);
    let (mut client, mut server) = connected(&pair, 810);
    server.request_client_certificate().expect("asks");
    client.receive(&server.take_output(), NOW).expect("answers");
    let secret = pair.client_log.secret("CLIENT_TRAFFIC_SECRET_0");
    let keys = || {
        TrafficSecret::from_bytes(SUITE, &secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys")
    };
    let mut opener = Opener::new(keys());
    let mut deframer = crate::Deframer::new();
    deframer.push(&client.take_output());
    let mut plaintext = Vec::new();
    while let Some(record) = deframer.next_record().expect("records") {
        plaintext.extend_from_slice(opener.open(record).expect("opens").content);
    }
    let answer = messages(&plaintext);
    let mut sealer = Sealer::new(keys());
    let mut forged = Vec::new();
    let _ = sealer.seal(ContentType::Handshake, &answer[0], 0, &mut forged);
    let _ = sealer.seal(ContentType::ApplicationData, b"between", 0, &mut forged);
    let rest: Vec<u8> = answer[1..].concat();
    let _ = sealer.seal(ContentType::Handshake, &rest, 0, &mut forged);
    assert_eq!(server.receive(&forged, NOW), Err(Error::UnexpectedMessage));
}

/// A KeyUpdate that ends the record holding the client's Certificate, and
/// the rest of the answer under the updated key, as a client that updated
/// in the middle would send it: refused at the KeyUpdate, since nothing
/// may come between the answer's messages (§4.7.2).
#[test]
fn a_key_update_inside_the_answer_is_unexpected_message() {
    let pair = pha_pair(true, true, 60);
    let (mut client, mut server) = connected(&pair, 815);
    server.request_client_certificate().expect("asks");
    client.receive(&server.take_output(), NOW).expect("answers");
    let mut secret =
        TrafficSecret::from_bytes(SUITE, &pair.client_log.secret("CLIENT_TRAFFIC_SECRET_0"))
            .expect("secret");
    let mut opener = Opener::new(secret.traffic_keys().expect("keys"));
    let mut deframer = crate::Deframer::new();
    deframer.push(&client.take_output());
    let mut plaintext = Vec::new();
    while let Some(record) = deframer.next_record().expect("records") {
        plaintext.extend_from_slice(opener.open(record).expect("opens").content);
    }
    let answer = messages(&plaintext);
    assert_eq!(answer[0][0], kind::CERTIFICATE);
    let mut first = answer[0].clone();
    first.extend_from_slice(&[kind::KEY_UPDATE, 0, 0, 1, 0]);
    let mut forged = Vec::new();
    let mut sealer = Sealer::new(secret.traffic_keys().expect("keys"));
    let _ = sealer.seal(ContentType::Handshake, &first, 0, &mut forged);
    secret.update().expect("next secret");
    let mut sealer = Sealer::new(secret.traffic_keys().expect("keys"));
    let _ = sealer.seal(
        ContentType::Handshake,
        &answer[1..].concat(),
        0,
        &mut forged,
    );
    assert_eq!(server.receive(&forged, NOW), Err(Error::UnexpectedMessage));
    let alert = server_alert(
        &server.take_output(),
        &pair.server_log.secret("SERVER_TRAFFIC_SECRET_0"),
    );
    assert_eq!(alert, AlertDescription::UnexpectedMessage);
    assert!(
        server.peer_certificates().is_empty(),
        "no client certificate"
    );
}

#[test]
fn a_certificate_request_to_a_client_that_did_not_offer_is_unexpected_message() {
    let pair = pair_with(ml_dsa_key(64), |c| c, |s| s.num_tickets(0));
    let (mut client, _) = connected(&pair, 820);
    let request =
        crate::message::encode_certificate_request(&[1; 32], [0x0904], &[]).expect("encodes");
    let secret = pair.server_log.secret("SERVER_TRAFFIC_SECRET_0");
    let mut sealer = Sealer::new(
        TrafficSecret::from_bytes(SUITE, &secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    let mut sealed = Vec::new();
    let _ = sealer.seal(ContentType::Handshake, &request, 0, &mut sealed);
    assert_eq!(client.receive(&sealed, NOW), Err(Error::UnexpectedMessage));
    // An empty context is refused too, by a client that offered.
    let pair = pha_pair(true, true, 60);
    let (mut client, _) = connected(&pair, 830);
    let request = crate::message::encode_certificate_request(&[], [0x0904], &[]).expect("encodes");
    let secret = pair.server_log.secret("SERVER_TRAFFIC_SECRET_0");
    let mut sealer = Sealer::new(
        TrafficSecret::from_bytes(SUITE, &secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys"),
    );
    let mut sealed = Vec::new();
    let _ = sealer.seal(ContentType::Handshake, &request, 0, &mut sealed);
    assert_eq!(client.receive(&sealed, NOW), Err(Error::IllegalParameter));
    assert!(!records(&client.take_output()).is_empty(), "an alert");
}
