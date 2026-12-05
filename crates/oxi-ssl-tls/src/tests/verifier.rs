//! The verifier wiring: [`PathVerifier`] in whole handshakes over memory,
//! checking chains that a test authority issues.

use alloc::string::String;
use alloc::sync::Arc;

use oxi_ssl_asn1::{DateTime, ObjectIdentifier};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder, ExtendedKeyUsage,
    Extension, GeneralName, KeyUsage, Name, SubjectAltName, TrustStore, Validity,
};

use super::{NOW, ed25519_key, p256_key, pump_at, rsa_key};
use crate::test_support::TestRng;
use crate::{
    AlertDescription, CertifiedKey, ClientAuth, ClientConfig, ClientConfigBuilder, Connection,
    Error, PathVerifier, ServerConfig, ServerConfigBuilder, UnixTime,
};

const SERVER_AUTH: ObjectIdentifier = ExtendedKeyUsage::SERVER_AUTH;
const CLIENT_AUTH: ObjectIdentifier = ExtendedKeyUsage::CLIENT_AUTH;

fn name(text: &str) -> Name {
    Name::from_attributes([(
        oxi_ssl_x509::name::attribute::COMMON_NAME,
        AttributeValue::Utf8(String::from(text)),
    )])
}

fn validity() -> Validity {
    Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    )
}

fn ecdsa(key: &PrivateKey, digest: Digest) -> Algorithm {
    Algorithm::for_key(key.algorithm(), Some(digest)).expect("an ECDSA algorithm")
}

/// A certificate authority for tests: a self-signed P-256 root that signs
/// with ECDSA.
pub(crate) struct Authority {
    key: PrivateKey,
    name: Name,
    root: Certificate,
}

impl Authority {
    pub(crate) fn new(seed: u64) -> Self {
        let key = p256_key(seed);
        let name = name(&alloc::format!("test authority {seed}"));
        let root = CertificateBuilder::new(
            1.into(),
            name.clone(),
            validity(),
            name.clone(),
            &key.public_key(),
        )
        .extension(Extension::from_value(
            true,
            &BasicConstraints {
                ca: true,
                path_len_constraint: None,
            },
        ))
        .extension(Extension::from_value(
            true,
            &KeyUsage::new(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN).expect("usage"),
        ))
        .sign_deterministic(&key, ecdsa(&key, Digest::Sha256))
        .expect("signs");
        Self { key, name, root }
    }

    /// A leaf for `key`, naming DNS:localhost, for the extended key usages
    /// `usages`, signed with ECDSA over `digest`.
    pub(crate) fn issue(
        &self,
        key: &PrivateKey,
        serial: u64,
        usages: &[ObjectIdentifier],
        digest: Digest,
    ) -> Certificate {
        CertificateBuilder::new(
            serial.into(),
            self.name.clone(),
            validity(),
            name("localhost"),
            &key.public_key(),
        )
        .extension(Extension::from_value(
            true,
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        ))
        .extension(Extension::from_value(
            true,
            &KeyUsage::new(KeyUsage::DIGITAL_SIGNATURE).expect("usage"),
        ))
        .extension(Extension::from_value(
            false,
            &ExtendedKeyUsage(usages.to_vec()),
        ))
        .extension(Extension::from_value(
            false,
            &SubjectAltName(alloc::vec![GeneralName::DnsName(String::from("localhost"))]),
        ))
        .sign_deterministic(&self.key, ecdsa(&self.key, digest))
        .expect("signs")
    }

    /// A trust store holding the root.
    pub(crate) fn store(&self) -> TrustStore {
        let mut store = TrustStore::new();
        store.add(self.root.clone());
        store
    }
}

/// Runs a handshake between a client and a server built from these
/// configurations, and returns both connections and the first error
/// either side hit.
pub(crate) fn run(
    client: ClientConfigBuilder,
    server: ServerConfigBuilder,
) -> (Connection, Connection, Result<(), Error>) {
    run_at(client, server, NOW)
}

/// [`run`] with both sides' clocks reading `now`.
pub(crate) fn run_at(
    client: ClientConfigBuilder,
    server: ServerConfigBuilder,
    now: UnixTime,
) -> (Connection, Connection, Result<(), Error>) {
    let mut client = Connection::client(
        Arc::new(client.build().expect("client config")),
        alloc::boxed::Box::new(TestRng::new(200)),
        now,
    )
    .expect("client starts");
    let mut server = Connection::server(
        Arc::new(server.build().expect("server config")),
        alloc::boxed::Box::new(TestRng::new(201)),
    );
    let result = pump_at(&mut client, &mut server, now);
    (client, server, result)
}

/// A server presenting a leaf the authority issued for serverAuth and
/// DNS:localhost, to a client whose verifier is `verifier` and whose
/// server name is `name`.
fn server_name_outcome(
    authority: &Authority,
    verifier: PathVerifier,
    name: Option<&str>,
) -> Result<(), Error> {
    let key = ed25519_key(41);
    let leaf = authority.issue(&key, 2, &[SERVER_AUTH], Digest::Sha256);
    let certified = CertifiedKey::new(alloc::vec![leaf], key).expect("pair");
    let mut client = ClientConfig::builder(Arc::new(verifier));
    if let Some(name) = name {
        client = client.server_name(name);
    }
    let (client, _, result) = run(client, ServerConfig::builder(alloc::vec![certified]));
    assert_eq!(client.is_connected(), result.is_ok());
    result
}

#[test]
fn a_server_verifier_without_a_server_name_refuses_every_server() {
    let authority = Authority::new(40);
    let outcome = |name| {
        server_name_outcome(
            &authority,
            PathVerifier::for_servers(authority.store()),
            name,
        )
    };
    assert_eq!(outcome(Some("localhost")), Ok(()));
    assert_eq!(outcome(Some("wrong.example")), Err(Error::BadCertificate));
    assert_eq!(outcome(None), Err(Error::BadCertificate));
}

#[test]
fn a_server_verifier_without_an_identity_check_passes_any_name() {
    let authority = Authority::new(40);
    let outcome = |name| {
        server_name_outcome(
            &authority,
            PathVerifier::for_servers_without_identity_check(authority.store()),
            name,
        )
    };
    assert_eq!(outcome(Some("localhost")), Ok(()));
    assert_eq!(outcome(Some("wrong.example")), Ok(()));
    assert_eq!(outcome(None), Ok(()));
    // It still checks the chain.
    assert_eq!(
        server_name_outcome(
            &authority,
            PathVerifier::for_servers_without_identity_check(Authority::new(42).store()),
            None,
        ),
        Err(Error::UnknownCa)
    );
}

/// A client checking with `verifier` and naming localhost, against a
/// server presenting `leaf` for `key`.
fn server_chain_outcome(
    verifier: PathVerifier,
    leaf: Certificate,
    key: PrivateKey,
    now: UnixTime,
) -> Result<(), Error> {
    let certified = CertifiedKey::new(alloc::vec![leaf], key).expect("pair");
    let client = ClientConfig::builder(Arc::new(verifier)).server_name("localhost");
    let (client, _, result) = run_at(client, ServerConfig::builder(alloc::vec![certified]), now);
    assert_eq!(client.is_connected(), result.is_ok());
    result
}

/// A server checking clients with `verifier`, against a client
/// presenting `leaf` for `key`; returns the server's error and the alert
/// the client received.
fn client_chain_outcome(
    verifier: PathVerifier,
    leaf: Certificate,
    key: PrivateKey,
) -> Result<(), (Error, Error)> {
    let server_authority = Authority::new(50);
    let server_key = ed25519_key(51);
    let server_leaf = server_authority.issue(&server_key, 2, &[SERVER_AUTH], Digest::Sha256);
    let client = ClientConfig::builder(Arc::new(PathVerifier::for_servers(
        server_authority.store(),
    )))
    .server_name("localhost")
    .client_certificate(CertifiedKey::new(alloc::vec![leaf], key).expect("pair"));
    let server = ServerConfig::builder(alloc::vec![
        CertifiedKey::new(alloc::vec![server_leaf], server_key).expect("pair"),
    ])
    .client_auth(ClientAuth::Required(Arc::new(verifier)));
    let (mut client, mut server, result) = run(client, server);
    match result {
        Ok(()) => {
            assert!(server.is_connected());
            Ok(())
        }
        Err(error) => {
            let alert = client
                .receive(&server.take_output(), NOW)
                .expect_err("the server's alert");
            Err((error, alert))
        }
    }
}

#[test]
fn each_verifier_holds_a_chain_to_its_own_purpose() {
    // sslserver for a server's chain, sslclient for a client's: a leaf for
    // the other use is unsupported_certificate (docs/research/tls13-oracle.md).
    let authority = Authority::new(43);
    let leaf = |seed, usage| {
        let key = ed25519_key(seed);
        (
            authority.issue(&key, u64::from(seed), &[usage], Digest::Sha256),
            key,
        )
    };
    let for_servers = || PathVerifier::for_servers(authority.store());
    let (server_leaf, key) = leaf(44, SERVER_AUTH);
    assert_eq!(
        server_chain_outcome(for_servers(), server_leaf, key, NOW),
        Ok(())
    );
    let (client_leaf, key) = leaf(45, CLIENT_AUTH);
    assert_eq!(
        server_chain_outcome(for_servers(), client_leaf, key, NOW),
        Err(Error::UnsupportedCertificate)
    );

    let for_clients = || PathVerifier::for_clients(authority.store());
    let (client_leaf, key) = leaf(46, CLIENT_AUTH);
    assert_eq!(
        client_chain_outcome(for_clients(), client_leaf, key),
        Ok(())
    );
    let (server_leaf, key) = leaf(47, SERVER_AUTH);
    assert_eq!(
        client_chain_outcome(for_clients(), server_leaf, key),
        Err((
            Error::UnsupportedCertificate,
            Error::PeerAlert(AlertDescription::UnsupportedCertificate)
        ))
    );
}

#[test]
fn a_client_chain_from_an_authority_the_server_does_not_trust_is_unknown_ca() {
    let trusted = Authority::new(60);
    let stranger = Authority::new(61);
    let key = ed25519_key(62);
    let leaf = stranger.issue(&key, 2, &[CLIENT_AUTH], Digest::Sha256);
    assert_eq!(
        client_chain_outcome(PathVerifier::for_clients(trusted.store()), leaf, key),
        Err((
            Error::UnknownCa,
            Error::PeerAlert(AlertDescription::UnknownCa)
        ))
    );
}

#[test]
fn security_level_2_refuses_a_sha_1_signature_and_an_rsa_1024_key() {
    // Both oracles' TLS default; with no level, the same chains pass.
    let authority = Authority::new(70);
    let key = ed25519_key(71);
    let sha1 = authority.issue(&key, 2, &[SERVER_AUTH], Digest::Sha1);
    let rsa_1024 = rsa_key(1024);
    let small = authority.issue(&rsa_1024, 3, &[SERVER_AUTH], Digest::Sha256);
    // The outcome at level 2, the default, and with no level.
    let outcomes = |leaf: Certificate, key: fn() -> PrivateKey| {
        let verifier = || PathVerifier::for_servers(authority.store());
        (
            server_chain_outcome(verifier(), leaf.clone(), key(), NOW),
            server_chain_outcome(verifier().security_level(None), leaf, key(), NOW),
        )
    };
    assert_eq!(
        outcomes(sha1, || ed25519_key(71)),
        (Err(Error::BadCertificate), Ok(())),
        "SHA-1"
    );
    assert_eq!(
        outcomes(small, || rsa_key(1024)),
        (Err(Error::BadCertificate), Ok(())),
        "RSA-1024"
    );
}

#[test]
fn a_chain_is_checked_at_the_callers_time() {
    // The leaf is valid from 2026-01-01 to 2036-01-01.
    let authority = Authority::new(80);
    let outcome = |now| {
        let key = ed25519_key(81);
        let leaf = authority.issue(&key, 2, &[SERVER_AUTH], Digest::Sha256);
        server_chain_outcome(PathVerifier::for_servers(authority.store()), leaf, key, now)
    };
    assert_eq!(outcome(NOW), Ok(()));
    assert_eq!(
        outcome(UnixTime(1_735_689_600)),
        Err(Error::CertificateExpired),
        "2025-01-01"
    );
    assert_eq!(
        outcome(UnixTime(2_209_017_600)),
        Err(Error::CertificateExpired),
        "2040-01-01"
    );
}
