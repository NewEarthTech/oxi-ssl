//! Whole handshakes between a client and a server of this crate, over
//! memory, and the refusals a broken peer meets.

mod cbc_timing;
mod cost;
mod early_data;
mod extended;
mod ffdhe13;
mod grease;
mod hello_retry;
mod message_callback;
mod post_handshake;
mod preference;
mod psk13;
mod record_limit;
mod record_settings;
mod records;
mod refusals;
mod resumption;
mod rsa_timing;
mod server_name;
mod signatures;
mod stapling;
mod stateful;
mod tls12;
mod tls12_dhe;
mod tls12_exchange;
mod tls12_refusals;
mod tls12_resumption;
mod verifier;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::Mutex;

use oxi_ssl_asn1::DateTime;
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_pkey::{ec, ed25519, ml_dsa};
use oxi_ssl_x509::{Algorithm, Certificate, CertificateBuilder, Name, Validity};

use crate::test_support::TestRng;
use crate::{
    CertificateVerifier, CertifiedKey, CipherSuite, ClientAuth, ClientConfig, Connection, Error,
    KeyLog, NamedGroup, ServerConfig, SignatureScheme, UnixTime,
};

pub(crate) const NOW: UnixTime = UnixTime(1_796_400_000);

/// The TLS 1.3 suite two default configurations agree on: the server's
/// first that the client offers.
pub(crate) const DEFAULT_SUITE: CipherSuite = crate::config::DEFAULT_SUITES[0];

/// A TLS 1.3 suite whose hash is not `suite`'s.
pub(crate) fn of_another_hash(suite: CipherSuite) -> CipherSuite {
    CipherSuite::ALL
        .iter()
        .copied()
        .find(|other| other.hash_len() != suite.hash_len())
        .expect("suites of two hashes")
}

/// A certificate for `key`, self-signed; an RSA key's is signed by a fixed
/// Ed25519 key instead, since the certificate builder signs no RSA. The
/// state machines' tests trust certificates byte for byte, so the issuer
/// does not matter.
pub(crate) fn self_signed(key: &PrivateKey, serial: u64) -> Certificate {
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let rsa_issuer;
    let signer = match key {
        PrivateKey::Rsa(_) | PrivateKey::RsaPss { .. } => {
            rsa_issuer = ed25519_key(250);
            &rsa_issuer
        }
        _ => key,
    };
    let algorithm = Algorithm::for_key(
        signer.algorithm(),
        match signer {
            PrivateKey::Ec { key, .. } => Some(match key.curve() {
                ec::Curve::P256 => oxi_ssl_hash::Algorithm::Sha256,
                ec::Curve::P384 => oxi_ssl_hash::Algorithm::Sha384,
                _ => oxi_ssl_hash::Algorithm::Sha512,
            }),
            _ => None,
        },
    )
    .expect("an algorithm for the key");
    let name = Name::from_attributes([(
        oxi_ssl_x509::name::attribute::COMMON_NAME,
        oxi_ssl_x509::AttributeValue::Utf8(alloc::format!("test {serial}")),
    )]);
    CertificateBuilder::new(
        serial.into(),
        name.clone(),
        validity,
        name,
        &key.public_key(),
    )
    .sign_deterministic(signer, algorithm)
    .expect("signs")
}

pub(crate) fn ml_dsa_key(seed: u8) -> PrivateKey {
    PrivateKey::from(ml_dsa::SigningKey::from_seed(
        ml_dsa::ParameterSet::MlDsa44,
        &[seed; 32],
    ))
}

pub(crate) fn p256_key(seed: u64) -> PrivateKey {
    PrivateKey::from(
        ec::PrivateKey::generate(ec::Curve::P256, &mut TestRng::new(seed)).expect("key"),
    )
}

pub(crate) fn ed25519_key(seed: u8) -> PrivateKey {
    PrivateKey::from(ed25519::SigningKey::from_seed(&[seed; 32]))
}

/// An RSA key of `bits` bits under rsaEncryption, made once per size:
/// generating one is slow.
pub(crate) fn rsa_key(bits: usize) -> PrivateKey {
    use oxi_ssl_pkey::rsa::{F4, RsaPrivateKey};
    struct Primes {
        bits: usize,
        p: Vec<u8>,
        q: Vec<u8>,
    }
    static KEYS: Mutex<Vec<Primes>> = Mutex::new(Vec::new());
    let mut keys = KEYS.lock().expect("lock");
    if !keys.iter().any(|primes| primes.bits == bits) {
        let key =
            RsaPrivateKey::generate(bits, &F4, &mut TestRng::new(bits as u64)).expect("generates");
        keys.push(Primes {
            bits,
            p: key.p().to_vec(),
            q: key.q().to_vec(),
        });
    }
    let primes = keys
        .iter()
        .find(|primes| primes.bits == bits)
        .expect("made");
    PrivateKey::Rsa(RsaPrivateKey::from_primes(&primes.p, &primes.q, &F4).expect("primes"))
}

/// A certified key and a verifier that trusts its certificate.
pub(crate) fn identity(
    key: PrivateKey,
    serial: u64,
) -> (CertifiedKey, Arc<dyn CertificateVerifier>) {
    let certificate = self_signed(&key, serial);
    let verifier = TrustExactly(certificate.clone());
    (
        CertifiedKey::new(alloc::vec![certificate], key).expect("pair"),
        Arc::new(verifier),
    )
}

/// Trusts one certificate, byte for byte, and nothing else: the state
/// machines' tests need no path validation, which
/// [`PathVerifier`](crate::PathVerifier) and the conformance tests cover.
pub(crate) struct TrustExactly(pub(crate) Certificate);

impl CertificateVerifier for TrustExactly {
    fn verify(
        &self,
        end_entity: &Certificate,
        _intermediates: &[Certificate],
        _ocsp_responses: &[Option<Vec<u8>>],
        _server_name: Option<&str>,
        _now: UnixTime,
    ) -> Result<(), Error> {
        if end_entity.to_der() == self.0.to_der() {
            Ok(())
        } else {
            Err(Error::UnknownCa)
        }
    }
}

/// Collects key log lines as `LABEL client_random secret`, in hex.
#[derive(Default)]
pub(crate) struct Lines(Mutex<Vec<String>>);

impl KeyLog for Lines {
    fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]) {
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|b| alloc::format!("{b:02x}"))
                .collect::<String>()
        };
        self.0.lock().expect("lock").push(alloc::format!(
            "{label} {} {}",
            hex(client_random),
            hex(secret)
        ));
    }
}

impl Lines {
    /// The labels of the lines logged so far, in order.
    pub(crate) fn labels(&self) -> Vec<String> {
        self.0
            .lock()
            .expect("lock")
            .iter()
            .map(|line| line.split(' ').next().expect("label").into())
            .collect()
    }

    pub(crate) fn secret(&self, label: &str) -> Vec<u8> {
        let lines = self.0.lock().expect("lock");
        let line = lines
            .iter()
            .rev()
            .find(|line| line.starts_with(&alloc::format!("{label} ")))
            .expect("logged");
        let hex = line.rsplit(' ').next().expect("secret");
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect()
    }

    pub(crate) fn sorted(&self) -> Vec<String> {
        let mut lines = self.0.lock().expect("lock").clone();
        lines.sort();
        lines
    }
}

/// A client and a server that trust each other's certificates.
pub(crate) struct Pair {
    pub(crate) client: Arc<ClientConfig>,
    pub(crate) server: Arc<ServerConfig>,
    pub(crate) client_log: Arc<Lines>,
    pub(crate) server_log: Arc<Lines>,
}

pub(crate) fn pair_with(
    server_key: PrivateKey,
    client: impl FnOnce(crate::ClientConfigBuilder) -> crate::ClientConfigBuilder,
    server: impl FnOnce(crate::ServerConfigBuilder) -> crate::ServerConfigBuilder,
) -> Pair {
    let (certified, verifier) = identity(server_key, 1);
    let client_log = Arc::new(Lines::default());
    let server_log = Arc::new(Lines::default());
    let client = client(ClientConfig::builder(verifier).key_log(client_log.clone()))
        .build()
        .expect("client config");
    let server = server(ServerConfig::builder(alloc::vec![certified]).key_log(server_log.clone()))
        .build()
        .expect("server config");
    Pair {
        client: Arc::new(client),
        server: Arc::new(server),
        client_log,
        server_log,
    }
}

pub(crate) fn connect(pair: Pair, seed: u64) -> (Connection, Connection, Pair) {
    let client = Connection::client(Arc::clone(&pair.client), Box::new(TestRng::new(seed)), NOW)
        .expect("client starts");
    let server = Connection::server(Arc::clone(&pair.server), Box::new(TestRng::new(seed + 1)));
    (client, server, pair)
}

/// Moves bytes both ways until neither side has anything to send, and
/// returns the first error either side hit.
pub(crate) fn pump(client: &mut Connection, server: &mut Connection) -> Result<(), Error> {
    pump_at(client, server, NOW)
}

/// [`pump`] with both sides' clocks reading `now`.
pub(crate) fn pump_at(
    client: &mut Connection,
    server: &mut Connection,
    now: UnixTime,
) -> Result<(), Error> {
    for _ in 0..32 {
        let to_server = client.take_output();
        let to_client = server.take_output();
        if to_server.is_empty() && to_client.is_empty() {
            return Ok(());
        }
        if !to_server.is_empty() {
            server.receive(&to_server, now)?;
        }
        if !to_client.is_empty() {
            client.receive(&to_client, now)?;
        }
    }
    Ok(())
}

fn handshake(pair: Pair) -> (Connection, Connection, Pair) {
    let (mut client, mut server, pair) = connect(pair, 10);
    pump(&mut client, &mut server).expect("handshake");
    assert!(client.is_connected(), "client: {:?}", client.error());
    assert!(server.is_connected(), "server: {:?}", server.error());
    (client, server, pair)
}

#[test]
fn every_group_completes_a_handshake_with_matching_secrets() {
    for &group in NamedGroup::ALL.iter().filter(|g| g.is_supported()) {
        let pair = pair_with(
            ml_dsa_key(1),
            |c| c.groups(&[group]).key_shares(&[group]),
            |s| s.groups(&[group]),
        );
        let (client, server, pair) = handshake(pair);
        assert_eq!(client.group(), Some(group), "{group}");
        assert_eq!(server.group(), Some(group), "{group}");
        assert_eq!(
            pair.client_log.sorted(),
            pair.server_log.sorted(),
            "{group}"
        );
        assert_eq!(pair.client_log.sorted().len(), 5, "{group}");
    }
}

#[test]
fn every_suite_completes_a_handshake() {
    for &suite in CipherSuite::ALL {
        let pair = pair_with(
            ml_dsa_key(2),
            |c| c.cipher_suites(&[suite]),
            |s| s.cipher_suites(CipherSuite::ALL),
        );
        let (client, server, _) = handshake(pair);
        assert_eq!(client.cipher_suite(), Some(suite));
        assert_eq!(server.cipher_suite(), Some(suite));
    }
}

#[test]
fn the_server_picks_the_suite_in_its_order_chacha20_poly1305_first_by_default() {
    // Where OpenSSL's server follows the client's order (ADR 0011: no
    // AES-NI makes AES-GCM slow here).
    let chacha = CipherSuite::ChaCha20Poly1305Sha256;
    let aes256 = CipherSuite::Aes256GcmSha384;
    let aes128 = CipherSuite::Aes128GcmSha256;
    assert_eq!(DEFAULT_SUITE, chacha);
    for (offered, server, chosen) in [
        (None, None, chacha),
        (Some(&[aes256, aes128, chacha][..]), None, chacha),
        (Some(&[aes128, aes256][..]), None, aes256),
        (
            Some(&[chacha, aes128][..]),
            Some(&[aes128, chacha][..]),
            aes128,
        ),
    ] {
        let pair = pair_with(
            ml_dsa_key(1),
            |c| match offered {
                Some(suites) => c.cipher_suites(suites),
                None => c,
            },
            |s| match server {
                Some(suites) => s.cipher_suites(suites),
                None => s,
            },
        );
        let (client, server, _) = handshake(pair);
        assert_eq!(client.cipher_suite(), Some(chosen), "{offered:?}");
        assert_eq!(server.cipher_suite(), Some(chosen));
    }
}

#[test]
fn ecdsa_and_ed25519_certificates_authenticate_the_server() {
    for (key, scheme) in [
        (p256_key(3), SignatureScheme::EcdsaSecp256r1Sha256),
        (ed25519_key(4), SignatureScheme::Ed25519),
    ] {
        let (client, server, _) = handshake(pair_with(key, |c| c, |s| s));
        assert_eq!(client.peer_signature_scheme(), Some(scheme));
        assert_eq!(server.signature_scheme(), Some(scheme));
        assert_eq!(client.peer_certificates().len(), 1);
    }
}

#[test]
fn application_data_flows_both_ways() {
    let (mut client, mut server, _) = handshake(pair_with(ml_dsa_key(5), |c| c, |s| s));
    let data: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
    client.send(&data).expect("sends");
    server.send(b"pong").expect("sends");
    pump(&mut client, &mut server).expect("delivers");
    let mut received = alloc::vec![0u8; data.len() + 1];
    assert_eq!(server.read(&mut received), data.len());
    assert_eq!(&received[..data.len()], &data[..]);
    let mut pong = [0u8; 8];
    assert_eq!(client.read(&mut pong), 4);
    assert_eq!(&pong[..4], b"pong");
}

#[test]
fn a_missing_share_brings_a_hello_retry_request() {
    let pair = pair_with(
        ml_dsa_key(6),
        |c| {
            c.groups(&[NamedGroup::X25519, NamedGroup::X25519MlKem768])
                .key_shares(&[NamedGroup::X25519])
        },
        |s| s.groups(&[NamedGroup::X25519MlKem768]),
    );
    let (client, server, pair) = handshake(pair);
    assert!(client.hello_retried() && server.hello_retried());
    assert_eq!(client.group(), Some(NamedGroup::X25519MlKem768));
    assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
}

#[test]
fn a_cookie_hello_retry_request_is_echoed() {
    for compat in [true, false] {
        let pair = pair_with(
            ml_dsa_key(7),
            |c| c.middlebox_compatibility(compat),
            |s| s.hello_retry_cookie(true),
        );
        let (client, server, _) = handshake(pair);
        assert!(
            client.hello_retried() && server.hello_retried(),
            "compat {compat}"
        );
        assert_eq!(client.group(), Some(NamedGroup::X25519MlKem768));
    }
}

#[test]
fn client_authentication_succeeds_when_required() {
    let (client_certified, client_verifier) = identity(ml_dsa_key(9), 2);
    let pair = pair_with(
        p256_key(8),
        |c| c.client_certificate(client_certified),
        |s| s.client_auth(ClientAuth::Required(client_verifier)),
    );
    let (client, server, pair) = handshake(pair);
    assert_eq!(
        server.peer_signature_scheme(),
        Some(SignatureScheme::MlDsa44)
    );
    assert_eq!(client.signature_scheme(), Some(SignatureScheme::MlDsa44));
    assert_eq!(server.peer_certificates().len(), 1);
    assert_eq!(pair.client_log.sorted(), pair.server_log.sorted());
}

#[test]
fn a_client_reports_the_schemes_the_certificate_request_named() {
    let schemes = [
        SignatureScheme::Ed25519,
        SignatureScheme::MlDsa44,
        SignatureScheme::EcdsaSecp256r1Sha256,
    ];
    let codes: Vec<u16> = schemes.iter().map(|scheme| scheme.code()).collect();
    let (client_certified, client_verifier) = identity(ml_dsa_key(9), 2);
    let pair = pair_with(
        p256_key(8),
        |c| c.client_certificate(client_certified),
        |s| {
            s.client_auth(ClientAuth::Optional(client_verifier))
                .signature_schemes(&schemes)
        },
    );
    let (client, server, _) = handshake(pair);
    assert_eq!(client.requested_signature_schemes(), Some(&codes[..]));
    assert_eq!(
        client.requested_certificate_types(),
        None,
        "TLS 1.3 has none"
    );
    assert_eq!(server.requested_signature_schemes(), None);
    // No request, nothing to report.
    let (client, _, _) = handshake(pair_with(p256_key(8), |c| c, |s| s));
    assert_eq!(client.requested_signature_schemes(), None);
}

#[test]
fn a_client_without_a_certificate_is_refused_when_one_is_required() {
    let (_, client_verifier) = identity(ml_dsa_key(10), 2);
    let pair = pair_with(
        ml_dsa_key(11),
        |c| c,
        |s| s.client_auth(ClientAuth::Required(client_verifier)),
    );
    let (mut client, mut server, _) = connect(pair, 20);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::CertificateRequired)
    );
}

#[test]
fn a_client_without_a_certificate_goes_on_when_one_is_optional() {
    let (_, client_verifier) = identity(ml_dsa_key(12), 2);
    let pair = pair_with(
        ml_dsa_key(13),
        |c| c,
        |s| s.client_auth(ClientAuth::Optional(client_verifier)),
    );
    let (_, server, _) = handshake(pair);
    assert!(server.peer_certificates().is_empty());
}

#[test]
fn alpn_and_the_server_name_are_negotiated() {
    let pair = pair_with(
        ml_dsa_key(14),
        |c| {
            c.alpn_protocols(&[b"h2", b"http/1.1"])
                .server_name("example.com")
        },
        |s| s.alpn_protocols(&[b"http/1.1", b"h2"]),
    );
    let (client, server, _) = handshake(pair);
    assert_eq!(client.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(server.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(server.server_name(), Some("example.com"));
}

#[test]
fn no_common_alpn_protocol_is_refused() {
    let pair = pair_with(
        ml_dsa_key(15),
        |c| c.alpn_protocols(&[b"h2"]),
        |s| s.alpn_protocols(&[b"http/1.1"]),
    );
    let (mut client, mut server, _) = connect(pair, 30);
    assert_eq!(
        pump(&mut client, &mut server),
        Err(Error::NoApplicationProtocol)
    );
    assert_eq!(
        client.receive(&server.take_output(), NOW),
        Err(Error::PeerAlert(
            crate::AlertDescription::NoApplicationProtocol
        ))
    );
}

#[test]
fn key_updates_move_both_directions_forward() {
    let (mut client, mut server, _) = handshake(pair_with(ml_dsa_key(16), |c| c, |s| s));
    client.update_keys(true).expect("updates");
    client.send(b"after one").expect("sends");
    pump(&mut client, &mut server).expect("delivers");
    server.send(b"reply").expect("sends");
    server.update_keys(false).expect("updates");
    server.send(b"after two").expect("sends");
    pump(&mut client, &mut server).expect("delivers");
    let mut buffer = [0u8; 64];
    let read = server.read(&mut buffer);
    assert_eq!(&buffer[..read], b"after one");
    let read = client.read(&mut buffer);
    assert_eq!(&buffer[..read], b"replyafter two");
}

#[test]
fn close_notify_ends_each_direction() {
    let (mut client, mut server, _) = handshake(pair_with(ml_dsa_key(17), |c| c, |s| s));
    client.send(b"last words").expect("sends");
    client.close().expect("closes");
    assert_eq!(client.send(b"more"), Err(Error::ConnectionClosed));
    pump(&mut client, &mut server).expect("delivers");
    assert!(server.peer_closed());
    let mut buffer = [0u8; 16];
    let read = server.read(&mut buffer);
    assert_eq!(&buffer[..read], b"last words");
    server.close().expect("closes");
    pump(&mut client, &mut server).expect("delivers");
    assert!(client.peer_closed());
}

#[test]
fn the_exporter_agrees_on_both_sides() {
    let (client, server, _) = handshake(pair_with(ml_dsa_key(18), |c| c, |s| s));
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    client
        .export_keying_material(b"label", Some(b"context"), &mut a)
        .expect("exports");
    server
        .export_keying_material(b"label", Some(b"context"), &mut b)
        .expect("exports");
    assert_eq!(a, b);
    // In TLS 1.3 no context and an empty one are the same (§7.5).
    let (mut none, mut empty) = ([0u8; 32], [0u8; 32]);
    client
        .export_keying_material(b"label", None, &mut none)
        .expect("exports");
    server
        .export_keying_material(b"label", Some(b""), &mut empty)
        .expect("exports");
    assert_eq!(none, empty);
    assert_ne!(none, a);
}

#[test]
fn application_data_before_the_handshake_ends_is_refused_locally() {
    let pair = pair_with(ml_dsa_key(19), |c| c, |s| s);
    let (mut client, _, _) = connect(pair, 40);
    assert_eq!(client.send(b"early"), Err(Error::HandshakeIncomplete));
}

#[test]
fn a_server_skips_early_data_it_refuses_by_trial_decryption() {
    // A ClientHello offering early_data with a ticket this server cannot
    // open gets a full handshake, and the 0-RTT records that follow, which
    // the handshake key fails to open, are dropped, not refused (§4.3.10).
    let pair = pair_with(ml_dsa_key(20), |c| c, |s| s);
    let (mut client, mut server, _) = connect(pair, 50);
    let hello = client.take_output();
    let with_early_data = refusals::rewrite_client_hello(&hello, |extensions| {
        extensions.push((crate::extension::EARLY_DATA, Vec::new()));
        extensions.push((crate::extension::PSK_KEY_EXCHANGE_MODES, alloc::vec![1, 1]));
        extensions.push(refusals::psk_offer());
    });
    server.receive(&with_early_data, NOW).expect("answers");
    let reply = server.take_output();
    assert_eq!(reply[0], 22, "a handshake record");
    assert_ne!(
        &reply[11..43],
        &crate::message::HELLO_RETRY_RANDOM,
        "a ServerHello"
    );
    assert_eq!(server.early_data(), crate::EarlyData::Rejected);
    let junk = [
        23, 3, 3, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    ];
    server.receive(&junk, NOW).expect("skipped");
    server.receive(&junk, NOW).expect("skipped");
    assert!(server.is_handshaking());
}

/// The record version of each record in `bytes`, in order.
fn record_versions(bytes: &[u8]) -> Vec<u16> {
    let mut versions = Vec::new();
    let mut rest = bytes;
    while let [_, high, low, len_high, len_low, tail @ ..] = rest {
        versions.push(u16::from_be_bytes([*high, *low]));
        let len = usize::from(u16::from_be_bytes([*len_high, *len_low]));
        rest = tail.get(len..).expect("a whole record");
    }
    versions
}

#[test]
fn only_the_first_client_hello_goes_out_with_record_version_0x0301() {
    // §5.1: every record but a client's first ClientHello carries 0x0303,
    // the server's ServerHello and HelloRetryRequest included.
    let plain = pair_with(ml_dsa_key(22), |c| c, |s| s);
    let cookie = pair_with(ml_dsa_key(23), |c| c, |s| s.hello_retry_cookie(true));
    for (name, pair) in [("plain", plain), ("hello retry", cookie)] {
        let (mut client, mut server, _) = connect(pair, 120);
        let mut from_client = Vec::new();
        let mut from_server = Vec::new();
        for _ in 0..8 {
            let to_server = client.take_output();
            let to_client = server.take_output();
            if to_server.is_empty() && to_client.is_empty() {
                break;
            }
            from_client.extend(record_versions(&to_server));
            from_server.extend(record_versions(&to_client));
            server.receive(&to_server, NOW).expect("server");
            client.receive(&to_client, NOW).expect("client");
        }
        assert!(client.is_connected() && server.is_connected(), "{name}");
        assert_eq!(client.hello_retried(), name == "hello retry");
        assert_eq!(from_client.first(), Some(&0x0301), "{name}");
        assert!(from_client.len() > 1, "{name}");
        assert!(
            from_client[1..].iter().all(|&version| version == 0x0303),
            "{name}: client records {from_client:04x?}"
        );
        assert!(
            !from_server.is_empty() && from_server.iter().all(|&version| version == 0x0303),
            "{name}: server records {from_server:04x?}"
        );
    }
}

#[test]
fn a_connection_moves_between_threads() {
    fn send<T: Send>() {}
    send::<Connection>();
}

#[test]
fn grease_values_in_a_client_hello_are_passed_over() {
    let pair = pair_with(ml_dsa_key(21), |c| c, |s| s);
    let (mut client, mut server, _) = connect(pair, 60);
    let hello = refusals::rewrite_client_hello(&client.take_output(), |extensions| {
        for (code, data) in extensions.iter_mut() {
            match *code {
                crate::extension::SUPPORTED_GROUPS | crate::extension::SIGNATURE_ALGORITHMS => {
                    let mut list = alloc::vec![0x2a, 0x2a];
                    list.extend_from_slice(&data[2..]);
                    let len = (list.len() as u16).to_be_bytes();
                    *data = len.iter().copied().chain(list).collect();
                }
                crate::extension::SUPPORTED_VERSIONS => *data = alloc::vec![4, 0x7a, 0x7a, 3, 4],
                crate::extension::KEY_SHARE => {
                    let mut entries = alloc::vec![0x2a, 0x2a, 0, 1, 0];
                    entries.extend_from_slice(&data[2..]);
                    let len = (entries.len() as u16).to_be_bytes();
                    *data = len.iter().copied().chain(entries).collect();
                }
                _ => {}
            }
        }
        extensions.insert(0, (0x0a0a, Vec::new()));
        extensions.push((0xfafa, alloc::vec![0]));
    });
    server.receive(&hello, NOW).expect("GREASE is passed over");
    assert_eq!(server.group(), Some(NamedGroup::X25519MlKem768));
}
