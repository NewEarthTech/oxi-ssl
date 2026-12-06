//! A CertificateVerify must use a scheme its receiver offered (§4.5.2),
//! not only one the key signs with. An RSA key under rsaEncryption is the
//! one key TLS 1.3 lets sign with several schemes, so each test re-signs a
//! CertificateVerify, over the right transcript, in a scheme the key makes
//! and the receiver did not offer. Re-signed in the offered scheme instead,
//! the CertificateVerify passes, and only the Finished, which covered the
//! original, then fails.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_x509::ExtendedKeyUsage;

use super::refusals::{records, rewrite_flight};
use super::verifier::Authority;
use super::{Lines, NOW, TrustExactly, identity, ml_dsa_key, rsa_key};
use crate::message::encode_certificate_verify;
use crate::signature::{Signer, certificate_verify_content};
use crate::test_support::TestRng;
use crate::{
    CertifiedKey, ClientAuth, ClientConfig, Connection, Error, ServerConfig, SignatureScheme,
    Transcript,
};

const OFFERED: SignatureScheme = SignatureScheme::RsaPssRsaeSha256;
const UNOFFERED: SignatureScheme = SignatureScheme::RsaPssRsaeSha384;

/// A CertificateVerify in `scheme` by the test RSA key over `transcript`.
fn certificate_verify(scheme: SignatureScheme, signer: Signer, transcript: &Transcript) -> Vec<u8> {
    let content = certificate_verify_content(signer, transcript.hash().expect("hash").as_bytes());
    let signature = scheme
        .sign(&rsa_key(2048), &content, &mut TestRng::new(5))
        .expect("signs");
    encode_certificate_verify(scheme.code(), &signature).expect("encodes")
}

/// The handshake messages of a protected flight.
fn opened(flight: &[u8], suite: crate::CipherSuite, secret: &[u8]) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    let _ = rewrite_flight(flight, suite, secret, |opened| messages.clone_from(opened));
    messages
}

#[test]
fn a_server_certificate_verify_in_a_scheme_the_client_did_not_offer_is_refused() {
    let authority = Authority::new(90);
    let leaf = authority.issue(
        &rsa_key(2048),
        2,
        &[ExtendedKeyUsage::SERVER_AUTH],
        Digest::Sha256,
    );
    let server_log = Arc::new(Lines::default());
    let client = Arc::new(
        ClientConfig::builder(Arc::new(TrustExactly(leaf.clone())))
            .signature_schemes(&[OFFERED])
            .build()
            .expect("client config"),
    );
    let server = Arc::new(
        ServerConfig::builder(alloc::vec![
            CertifiedKey::new(alloc::vec![leaf], rsa_key(2048)).expect("pair")
        ])
        .key_log(server_log.clone())
        .build()
        .expect("server config"),
    );
    let resigned = |scheme: SignatureScheme| {
        let mut client = Connection::client(Arc::clone(&client), Box::new(TestRng::new(300)), NOW)
            .expect("client starts");
        let mut server = Connection::server(Arc::clone(&server), Box::new(TestRng::new(301)));
        let hello = client.take_output();
        server.receive(&hello, NOW).expect("flight");
        let flight = server.take_output();
        let suite = server.cipher_suite().expect("suite");
        let mut transcript = Transcript::new();
        transcript.add(&records(&hello)[0].1);
        transcript.select(suite).expect("suite");
        transcript.add(&records(&flight)[0].1);
        let secret = server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
        let flight = rewrite_flight(&flight, suite, &secret, |messages| {
            // EncryptedExtensions and Certificate, then CertificateVerify.
            transcript.add(&messages[0]);
            transcript.add(&messages[1]);
            messages[2] = certificate_verify(scheme, Signer::Server, &transcript);
        });
        client.receive(&flight, NOW)
    };
    assert_eq!(resigned(OFFERED), Err(Error::BadFinished));
    assert_eq!(resigned(UNOFFERED), Err(Error::UnofferedSignatureScheme));
}

#[test]
fn a_client_certificate_verify_in_a_scheme_the_server_did_not_offer_is_refused() {
    let authority = Authority::new(91);
    let client_leaf = authority.issue(
        &rsa_key(2048),
        3,
        &[ExtendedKeyUsage::CLIENT_AUTH],
        Digest::Sha256,
    );
    let (server_certified, server_verifier) = identity(ml_dsa_key(92), 4);
    let client_log = Arc::new(Lines::default());
    let server_log = Arc::new(Lines::default());
    let client = Arc::new(
        ClientConfig::builder(server_verifier)
            .client_certificate(
                CertifiedKey::new(alloc::vec![client_leaf.clone()], rsa_key(2048)).expect("pair"),
            )
            .key_log(client_log.clone())
            .build()
            .expect("client config"),
    );
    let server = Arc::new(
        ServerConfig::builder(alloc::vec![server_certified])
            .signature_schemes(&[SignatureScheme::MlDsa44, OFFERED])
            .client_auth(ClientAuth::Required(Arc::new(TrustExactly(client_leaf))))
            .key_log(server_log.clone())
            .build()
            .expect("server config"),
    );
    let resigned = |scheme: SignatureScheme| {
        let mut client = Connection::client(Arc::clone(&client), Box::new(TestRng::new(310)), NOW)
            .expect("client starts");
        let mut server = Connection::server(Arc::clone(&server), Box::new(TestRng::new(311)));
        let hello = client.take_output();
        server.receive(&hello, NOW).expect("flight");
        let server_flight = server.take_output();
        client.receive(&server_flight, NOW).expect("second flight");
        let client_flight = client.take_output();
        let suite = server.cipher_suite().expect("suite");
        let mut transcript = Transcript::new();
        transcript.add(&records(&hello)[0].1);
        transcript.select(suite).expect("suite");
        transcript.add(&records(&server_flight)[0].1);
        let server_secret = server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
        for message in opened(&server_flight, suite, &server_secret) {
            transcript.add(&message);
        }
        let client_secret = client_log.secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET");
        let client_flight = rewrite_flight(&client_flight, suite, &client_secret, |messages| {
            // Certificate, then CertificateVerify.
            transcript.add(&messages[0]);
            messages[1] = certificate_verify(scheme, Signer::Client, &transcript);
        });
        server.receive(&client_flight, NOW)
    };
    assert_eq!(resigned(OFFERED), Err(Error::BadFinished));
    assert_eq!(resigned(UNOFFERED), Err(Error::UnofferedSignatureScheme));
}

/// `rsa_pkcs1_sha256` in a client's `signature_algorithms` stands for
/// certificate signatures in TLS 1.3 (§4.3.3): a CertificateVerify in it
/// is `illegal_parameter`, even though the client offered it.
#[test]
fn a_certificate_verify_in_a_certificate_only_scheme_is_refused() {
    let authority = Authority::new(92);
    let leaf = authority.issue(
        &rsa_key(2048),
        4,
        &[ExtendedKeyUsage::SERVER_AUTH],
        Digest::Sha256,
    );
    let server_log = Arc::new(Lines::default());
    let client = Arc::new(
        ClientConfig::builder(Arc::new(TrustExactly(leaf.clone())))
            .signature_schemes(&[OFFERED, SignatureScheme::RsaPkcs1Sha256])
            .protocol_versions(&[crate::ProtocolVersion::Tls13])
            .build()
            .expect("client config"),
    );
    let server = Arc::new(
        ServerConfig::builder(alloc::vec![
            CertifiedKey::new(alloc::vec![leaf], rsa_key(2048)).expect("pair")
        ])
        .key_log(server_log.clone())
        .build()
        .expect("server config"),
    );
    let mut client = Connection::client(Arc::clone(&client), Box::new(TestRng::new(302)), NOW)
        .expect("client starts");
    let mut server = Connection::server(Arc::clone(&server), Box::new(TestRng::new(303)));
    server.receive(&client.take_output(), NOW).expect("flight");
    let flight = server.take_output();
    let suite = server.cipher_suite().expect("suite");
    let secret = server_log.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
    let flight = rewrite_flight(&flight, suite, &secret, |messages| {
        let code = SignatureScheme::RsaPkcs1Sha256.code();
        messages[2] = encode_certificate_verify(code, &[7; 256]).expect("encodes");
    });
    assert_eq!(
        client.receive(&flight, NOW),
        Err(Error::UnofferedSignatureScheme)
    );
}
