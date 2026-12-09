//! Certificate choice by `server_name` (RFC 6066 §3, RFC 9846 §4.5.1.2):
//! the set named for the client's name first, then its
//! `signature_algorithms`, else the default set, else a refusal.

use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_x509::Certificate;

use super::refusals::{alert, rewrite_flight};
use super::{NOW, connect, ml_dsa_key, p256_key, pump, self_signed};
use crate::extension::{Carrier, Extensions, SERVER_NAME};
use crate::message::kind;
use crate::{
    AlertDescription, CertificateVerifier, CertifiedKey, ClientConfig, ClientConfigBuilder, Error,
    ServerConfig, ServerConfigBuilder, SignatureScheme, UnixTime,
};

/// Trusts any certificate among its own, byte for byte.
struct TrustAny(Vec<Certificate>);

impl CertificateVerifier for TrustAny {
    fn verify(
        &self,
        end_entity: &Certificate,
        _intermediates: &[Certificate],
        _ocsp_responses: &[Option<Vec<u8>>],
        _server_name: Option<&str>,
        _now: UnixTime,
    ) -> Result<(), Error> {
        if self
            .0
            .iter()
            .any(|known| known.to_der() == end_entity.to_der())
        {
            Ok(())
        } else {
            Err(Error::UnknownCa)
        }
    }
}

/// Three certified keys: a default ML-DSA one, and an ML-DSA and an ECDSA
/// one for the name `alpha.example`.
fn keys() -> (Vec<Certificate>, [CertifiedKey; 3]) {
    let make = |key: oxi_ssl_pkcs::PrivateKey, serial| {
        let certificate = self_signed(&key, serial);
        (
            certificate.clone(),
            CertifiedKey::new(alloc::vec![certificate], key).expect("pair"),
        )
    };
    let (a, default) = make(ml_dsa_key(80), 80);
    let (b, alpha) = make(ml_dsa_key(81), 81);
    let (c, alpha_ec) = make(p256_key(82), 82);
    (alloc::vec![a, b, c], [default, alpha, alpha_ec])
}

/// Runs a handshake against a server built by `server` from the three keys,
/// and returns which of their certificates the client got, or the server's
/// error and alert.
fn serve(
    client: impl FnOnce(ClientConfigBuilder) -> ClientConfigBuilder,
    server: impl FnOnce([CertifiedKey; 3]) -> ServerConfigBuilder,
) -> Result<usize, (Error, AlertDescription)> {
    let (certificates, keys) = keys();
    let client = client(ClientConfig::builder(Arc::new(TrustAny(
        certificates.clone(),
    ))))
    .build()
    .expect("client config");
    let pair = super::Pair {
        client: Arc::new(client),
        server: Arc::new(server(keys).build().expect("server config")),
        client_log: Arc::default(),
        server_log: Arc::default(),
    };
    let (mut client, mut server, _) = connect(pair, 900);
    if let Err(error) = server.receive(&client.take_output(), NOW) {
        return Err((error, alert(&server.take_output(), None)));
    }
    pump(&mut client, &mut server).expect("handshake");
    let got = client.peer_certificates()[0].to_der().to_vec();
    Ok(certificates
        .iter()
        .position(|certificate| certificate.to_der() == got)
        .expect("one of the three"))
}

fn named(keys: [CertifiedKey; 3]) -> ServerConfigBuilder {
    let [default, alpha, alpha_ec] = keys;
    ServerConfig::builder(alloc::vec![default])
        .certificates_for_name("Alpha.Example", alloc::vec![alpha, alpha_ec])
}

#[test]
fn the_server_picks_by_name_then_by_signature_algorithms_else_the_default() {
    assert_eq!(
        serve(|c| c.server_name("alpha.example"), named),
        Ok(1),
        "the name's set, compared without case"
    );
    assert_eq!(
        serve(
            |c| c
                .server_name("alpha.example")
                .signature_schemes(&[SignatureScheme::EcdsaSecp256r1Sha256]),
            named
        ),
        Ok(2),
        "within the set, by signature_algorithms"
    );
    assert_eq!(serve(|c| c.server_name("other.example"), named), Ok(0));
    assert_eq!(serve(|c| c, named), Ok(0), "no name, the default");
}

#[test]
fn no_default_refuses_an_unknown_name_or_none() {
    let only_named = |keys: [CertifiedKey; 3]| {
        let [_, alpha, _] = keys;
        ServerConfig::builder(Vec::new()).certificates_for_name("alpha.example", alloc::vec![alpha])
    };
    assert_eq!(serve(|c| c.server_name("alpha.example"), only_named), Ok(1));
    assert_eq!(
        serve(|c| c.server_name("other.example"), only_named),
        Err((Error::UnrecognizedName, AlertDescription::UnrecognizedName))
    );
    assert_eq!(
        serve(|c| c, only_named),
        Err((Error::MissingExtension, AlertDescription::MissingExtension))
    );
}

/// The extensions of the EncryptedExtensions a server sends `name`.
fn encrypted_extensions(name: Option<&str>, named_sets: bool) -> Vec<u16> {
    let (certificates, [default, alpha, _]) = keys();
    let mut client = ClientConfig::builder(Arc::new(TrustAny(certificates)));
    if let Some(name) = name {
        client = client.server_name(name);
    }
    let lines = Arc::new(super::Lines::default());
    let mut server = ServerConfig::builder(alloc::vec![default]).key_log(lines.clone());
    if named_sets {
        server = server.certificates_for_name("alpha.example", alloc::vec![alpha]);
    }
    let pair = super::Pair {
        client: Arc::new(client.build().expect("client")),
        server: Arc::new(server.build().expect("server")),
        client_log: Arc::default(),
        server_log: lines.clone(),
    };
    let (mut client, mut server, _) = connect(pair, 910);
    server.receive(&client.take_output(), NOW).expect("answers");
    let secret = lines.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET");
    let mut found = Vec::new();
    rewrite_flight(
        &server.take_output(),
        crate::tests::DEFAULT_SUITE,
        &secret,
        |messages| {
            assert_eq!(messages[0][0], kind::ENCRYPTED_EXTENSIONS);
            let block = &messages[0][6..];
            let extensions =
                Extensions::parse(block, Carrier::EncryptedExtensions).expect("parses");
            found = [SERVER_NAME]
                .into_iter()
                .filter(|code| extensions.contains(*code))
                .collect();
        },
    );
    found
}

#[test]
fn the_server_acknowledges_a_name_it_used() {
    assert_eq!(
        encrypted_extensions(Some("alpha.example"), true),
        [SERVER_NAME]
    );
    assert!(encrypted_extensions(Some("other.example"), true).is_empty());
    assert!(
        encrypted_extensions(Some("other.example"), false).is_empty(),
        "a server with no named sets uses no name, as s_server without -servername"
    );
    assert!(encrypted_extensions(None, true).is_empty());
}

#[test]
fn a_named_set_must_be_well_formed() {
    let (_, [default, alpha, alpha_ec]) = keys();
    let refused = |builder: ServerConfigBuilder| builder.build().err();
    assert_eq!(
        refused(
            ServerConfig::builder(alloc::vec![default])
                .certificates_for_name("a.example", alloc::vec![alpha])
                .certificates_for_name("A.EXAMPLE", alloc::vec![alpha_ec])
        ),
        Some(Error::InvalidConfig),
        "a name twice"
    );
    let (_, [_, alpha, _]) = keys();
    assert_eq!(
        refused(ServerConfig::builder(Vec::new()).certificates_for_name("", alloc::vec![alpha])),
        Some(Error::InvalidConfig),
        "an empty name"
    );
    assert_eq!(
        refused(ServerConfig::builder(Vec::new()).certificates_for_name("a.example", Vec::new())),
        Some(Error::InvalidConfig),
        "an empty set"
    );
    assert_eq!(
        refused(ServerConfig::builder(Vec::new())),
        Some(Error::InvalidConfig),
        "no certificate at all"
    );
}

/// The first record a server sends a client of `versions` that names
/// `name`, under the unknown-name policy `policy`, and whether the
/// handshake then completes.
fn first_record(
    versions: &[crate::ProtocolVersion],
    name: Option<&str>,
    policy: crate::UnknownName,
) -> ((u8, Vec<u8>), Result<(), Error>) {
    // ECDSA keys on both sides of the name, so TLS 1.2 runs either way.
    let (mut certificates, [_, _, default_ec]) = keys();
    let (more, [_, _, named_ec]) = keys();
    certificates.extend(more);
    let mut client = ClientConfig::builder(Arc::new(TrustAny(certificates)))
        .protocol_versions(versions)
        .tls12_cipher_suites(&[crate::Tls12CipherSuite::EcdheEcdsaAes128GcmSha256]);
    if let Some(name) = name {
        client = client.server_name(name);
    }
    let server = ServerConfig::builder(alloc::vec![default_ec])
        .certificates_for_name("alpha.example", alloc::vec![named_ec])
        .unknown_name(policy);
    let pair = super::Pair {
        client: Arc::new(client.build().expect("client config")),
        server: Arc::new(server.build().expect("server config")),
        client_log: Arc::default(),
        server_log: Arc::default(),
    };
    let (mut client, mut server, _) = connect(pair, 910);
    let received = server.receive(&client.take_output(), NOW);
    let answer = server.take_output();
    let first = super::refusals::records(&answer)
        .into_iter()
        .next()
        .expect("a record");
    let ended = received.and_then(|()| {
        client.receive(&answer, NOW)?;
        pump(&mut client, &mut server)?;
        if client.is_connected() {
            Ok(())
        } else {
            Err(Error::HandshakeIncomplete)
        }
    });
    (first, ended)
}

#[test]
fn an_unknown_name_is_served_warned_of_in_tls12_or_refused_as_set() {
    use crate::ProtocolVersion::{Tls12, Tls13};
    use crate::UnknownName::{Refuse, Serve, Warn};
    let warning = (21u8, alloc::vec![1, 112]);
    let fatal = (21u8, alloc::vec![2, 112]);
    // TLS 1.2 warns before its ServerHello and goes on.
    let (first, ended) = first_record(&[Tls12], Some("beta.example"), Warn);
    assert_eq!((first, ended), (warning, Ok(())));
    // TLS 1.3 has no warnings.
    let (first, ended) = first_record(&[Tls13], Some("beta.example"), Warn);
    assert_eq!((first.0, ended), (22, Ok(())));
    for versions in [&[Tls12][..], &[Tls13]] {
        let (first, ended) = first_record(versions, Some("beta.example"), Refuse);
        assert_eq!(
            (first, ended),
            (fatal.clone(), Err(Error::UnrecognizedName))
        );
        // No name, or a name the server knows, is never warned of.
        for policy in [Warn, Refuse] {
            for name in [None, Some("ALPHA.example")] {
                let (first, ended) = first_record(versions, name, policy);
                assert_eq!((first.0, ended), (22, Ok(())), "{name:?} {policy:?}");
            }
        }
        let (first, ended) = first_record(versions, Some("beta.example"), Serve);
        assert_eq!((first.0, ended), (22, Ok(())));
    }
}

/// Two certificates, an ECDSA one and an Ed25519 one, in `order`; the
/// client's schemes in `client`; returns the scheme the server signed with.
fn signed_with(
    versions: &[crate::ProtocolVersion],
    ed25519_first: bool,
    client: &[SignatureScheme],
) -> SignatureScheme {
    let make = |key: oxi_ssl_pkcs::PrivateKey, serial| {
        let certificate = self_signed(&key, serial);
        (
            certificate.clone(),
            CertifiedKey::new(alloc::vec![certificate], key).expect("pair"),
        )
    };
    let (ec_cert, ec) = make(p256_key(84), 84);
    let (ed_cert, ed) = make(super::ed25519_key(85), 85);
    let set = if ed25519_first {
        alloc::vec![ed, ec]
    } else {
        alloc::vec![ec, ed]
    };
    let client = ClientConfig::builder(Arc::new(TrustAny(alloc::vec![ec_cert, ed_cert])))
        .protocol_versions(versions)
        .signature_schemes(client)
        .build()
        .expect("client config");
    let pair = super::Pair {
        client: Arc::new(client),
        server: Arc::new(ServerConfig::builder(set).build().expect("server config")),
        client_log: Arc::default(),
        server_log: Arc::default(),
    };
    let (mut client, mut server, _) = connect(pair, 920);
    pump(&mut client, &mut server).expect("handshake");
    server.signature_scheme().expect("signed")
}

#[test]
fn the_client_s_scheme_order_picks_among_a_server_s_certificates() {
    use crate::ProtocolVersion::{Tls12, Tls13};
    use SignatureScheme::{EcdsaSecp256r1Sha256 as Ec, Ed25519 as Ed};
    for versions in [&[Tls13][..], &[Tls12]] {
        for ed25519_first in [false, true] {
            assert_eq!(signed_with(versions, ed25519_first, &[Ed, Ec]), Ed);
            assert_eq!(signed_with(versions, ed25519_first, &[Ec, Ed]), Ec);
            assert_eq!(signed_with(versions, ed25519_first, &[Ed]), Ed);
        }
    }
}
