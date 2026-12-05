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

use super::{ed25519_key, p256_key, pump};
use crate::test_support::TestRng;
use crate::{
    CertifiedKey, ClientConfig, ClientConfigBuilder, Connection, Error, PathVerifier, ServerConfig,
    ServerConfigBuilder,
};

const SERVER_AUTH: ObjectIdentifier = ExtendedKeyUsage::SERVER_AUTH;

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
    let mut client = Connection::client(
        Arc::new(client.build().expect("client config")),
        alloc::boxed::Box::new(TestRng::new(200)),
    )
    .expect("client starts");
    let mut server = Connection::server(
        Arc::new(server.build().expect("server config")),
        alloc::boxed::Box::new(TestRng::new(201)),
    );
    let result = pump(&mut client, &mut server);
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
