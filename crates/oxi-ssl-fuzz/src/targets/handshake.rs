//! TLS 1.3 handshakes in both roles, through `Connection` alone.
//!
//! The first input byte sets the run. Its high six bits plus one give how
//! many bytes each `receive` takes, and its low two bits pick what the
//! connection under test reads:
//!
//! 0. the rest as records, from its first flight on: the client's
//!    ClientHello for a server, the server's whole reply for a client;
//! 1. after a real first exchange, the rest sealed as its peer's encrypted
//!    handshake flight: the server's EncryptedExtensions through Finished
//!    for a client, the client's Certificate, CertificateVerify, and
//!    Finished for a server;
//! 2. after a whole real handshake, the rest sealed under the peer's first
//!    application traffic keys: KeyUpdate, NewSessionTicket, data, alerts;
//! 3. after a real first exchange, the rest as records where the encrypted
//!    flight belongs, unsealed.
//!
//! Sealed input is a list of items, each a content type, a 16-bit length,
//! and that many bytes; each becomes one record. Both peers draw from fixed
//! generators and log their secrets to the harness, so every run repeats
//! and the harness knows the keys to seal under.

use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

use oxi_ssl_asn1::DateTime;
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_pkey::ed25519;
use oxi_ssl_tls::{
    CertificateVerifier, CertifiedKey, CipherSuite, ClientAuth, ClientConfig, Connection,
    ContentType, Deframer, Error, KeyLog, NamedGroup, Opener, Sealer, ServerConfig, TrafficSecret,
    UnixTime,
};
use oxi_ssl_x509::{Algorithm, AttributeValue, Certificate, CertificateBuilder, Name, Validity};

use super::Outcome;
use super::keys::FixedRng;
use crate::rng::Rng;

/// The clock both peers see.
const NOW: UnixTime = UnixTime(1_796_400_000);

thread_local! {
    /// Secrets the peers logged in this thread's run, by label.
    static SECRETS: RefCell<Vec<(String, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
}

struct Secrets;

impl KeyLog for Secrets {
    fn log(&self, label: &str, _client_random: &[u8; 32], secret: &[u8]) {
        SECRETS.with_borrow_mut(|secrets| secrets.push((label.into(), secret.to_vec())));
    }
}

/// Takes any certificate, so a run reaches every message after it.
struct AcceptAll;

impl CertificateVerifier for AcceptAll {
    fn verify(
        &self,
        _end_entity: &Certificate,
        _intermediates: &[Certificate],
        _server_name: Option<&str>,
        _now: UnixTime,
    ) -> Result<(), Error> {
        Ok(())
    }
}

struct Peers {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
}

fn peers() -> Option<&'static Peers> {
    static PEERS: OnceLock<Option<Peers>> = OnceLock::new();
    PEERS.get_or_init(build).as_ref()
}

/// An Ed25519 key from a fixed seed and its self-signed certificate.
fn identity(seed: u8) -> Option<CertifiedKey> {
    let key = PrivateKey::from(ed25519::SigningKey::from_seed(&[seed; 32]));
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).ok()?,
        DateTime::new(2036, 1, 1, 0, 0, 0).ok()?,
    );
    let name = Name::from_attributes([(
        oxi_ssl_x509::name::attribute::COMMON_NAME,
        AttributeValue::Utf8(format!("fuzz {seed}")),
    )]);
    let certificate = CertificateBuilder::new(
        u64::from(seed).into(),
        name.clone(),
        validity,
        name,
        &key.public_key(),
    )
    .sign_deterministic(&key, Algorithm::for_key(key.algorithm(), None)?)
    .ok()?;
    CertifiedKey::new(vec![certificate], key).ok()
}

/// A client that offers every group but sends an X25519 share, and a
/// server that asks for a client certificate.
fn build() -> Option<Peers> {
    let verifier: Arc<dyn CertificateVerifier> = Arc::new(AcceptAll);
    let client = ClientConfig::builder(Arc::clone(&verifier))
        .key_shares(&[NamedGroup::X25519])
        .server_name("fuzz.example")
        .alpn_protocols(&[b"h2", b"http/1.1"])
        .client_certificate(identity(2)?)
        .key_log(Arc::new(Secrets))
        .build()
        .ok()?;
    let server = ServerConfig::builder(vec![identity(1)?])
        .alpn_protocols(&[b"http/1.1"])
        .client_auth(ClientAuth::Optional(verifier))
        .key_log(Arc::new(Secrets))
        .build()
        .ok()?;
    Some(Peers {
        client: Arc::new(client),
        server: Arc::new(server),
    })
}

fn rng(seed: u64) -> Box<FixedRng> {
    Box::new(FixedRng(Rng::new(seed)))
}

fn secret(label: &str) -> Option<Vec<u8>> {
    SECRETS.with_borrow(|secrets| {
        secrets
            .iter()
            .rev()
            .find(|(logged, _)| logged == label)
            .map(|(_, secret)| secret.clone())
    })
}

/// Hands `bytes` to `peer` `chunk` bytes at a time, up to its first error.
fn feed(peer: &mut Connection, bytes: &[u8], chunk: usize) {
    for piece in bytes.chunks(chunk) {
        if peer.receive(piece, NOW).is_err() {
            break;
        }
    }
    let mut buffer = [0u8; 4096];
    while peer.read(&mut buffer) > 0 {}
    let _ = (peer.take_output(), peer.is_connected(), peer.error());
}

/// One record per item of `items`, sealed under `secret` from sequence
/// number zero.
fn seal(suite: CipherSuite, secret: &[u8], items: &[u8]) -> Vec<u8> {
    let Ok(keys) =
        TrafficSecret::from_bytes(suite, secret).and_then(|secret| secret.traffic_keys())
    else {
        return Vec::new();
    };
    let mut sealer = Sealer::new(keys);
    let mut records = Vec::new();
    let mut rest = items;
    while let Some((&kind, after)) = rest.split_first()
        && let Some((len, after)) = after.split_first_chunk::<2>()
        && let Some((content, after)) =
            after.split_at_checked(usize::from(u16::from_be_bytes(*len)))
    {
        let content_type = match kind {
            21 => ContentType::Alert,
            23 => ContentType::ApplicationData,
            _ => ContentType::Handshake,
        };
        let _ = sealer.seal(content_type, content, 0, &mut records);
        rest = after;
    }
    records
}

/// Opens the protected records of `records` under `secret` and lists their
/// contents as items, the form `seal` reads.
fn open(suite: CipherSuite, secret: &[u8], records: &[u8]) -> Vec<u8> {
    let Ok(keys) =
        TrafficSecret::from_bytes(suite, secret).and_then(|secret| secret.traffic_keys())
    else {
        return Vec::new();
    };
    let mut opener = Opener::new(keys);
    let mut deframer = Deframer::new();
    deframer.push(records);
    let mut items = Vec::new();
    while let Ok(Some(record)) = deframer.next_record() {
        if record.content_type != ContentType::ApplicationData {
            continue;
        }
        let Ok(plaintext) = opener.open(record) else {
            break;
        };
        let Ok(len) = u16::try_from(plaintext.content.len()) else {
            break;
        };
        items.push(plaintext.content_type.code());
        items.extend_from_slice(&len.to_be_bytes());
        items.extend_from_slice(plaintext.content);
    }
    items
}

/// The records before the first protected one, and the rest.
fn split_protected(records: &[u8]) -> (&[u8], &[u8]) {
    let mut at = 0;
    while let Some(header) = records.get(at..at + 5) {
        if header[0] == 23 {
            break;
        }
        at += 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
    }
    records.split_at(at.min(records.len()))
}

/// A client and a server, the client's ClientHello sent and the server's
/// reply taken but not yet delivered.
struct Exchange {
    client: Connection,
    server: Connection,
    hello: Vec<u8>,
    reply: Vec<u8>,
}

fn exchange(peers: &Peers) -> Option<Exchange> {
    SECRETS.with_borrow_mut(Vec::clear);
    let mut client = Connection::client(Arc::clone(&peers.client), rng(2)).ok()?;
    let mut server = Connection::server(Arc::clone(&peers.server), rng(1));
    let hello = client.take_output();
    server.receive(&hello, NOW).ok()?;
    let reply = server.take_output();
    Some(Exchange {
        client,
        server,
        hello,
        reply,
    })
}

/// Seals `items` as the client's encrypted handshake flight, or after a
/// whole handshake as client application data, for a server to read.
pub(crate) fn server(input: &[u8]) -> Outcome {
    let (Some(peers), Some((&control, rest))) = (peers(), input.split_first()) else {
        return Outcome::Rejected;
    };
    let chunk = usize::from(control >> 2) + 1;
    if control & 3 == 0 {
        let mut server = Connection::server(Arc::clone(&peers.server), rng(1));
        feed(&mut server, rest, chunk);
        return Outcome::Accepted;
    }
    let Some(Exchange {
        mut client,
        mut server,
        reply,
        ..
    }) = exchange(peers)
    else {
        return Outcome::Rejected;
    };
    let (Some(suite), Ok(())) = (server.cipher_suite(), client.receive(&reply, NOW)) else {
        return Outcome::Rejected;
    };
    let flight = client.take_output();
    let bytes = match control & 3 {
        1 => secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET").map(|key| seal(suite, &key, rest)),
        2 => {
            if server.receive(&flight, NOW).is_err() {
                return Outcome::Rejected;
            }
            secret("CLIENT_TRAFFIC_SECRET_0").map(|key| seal(suite, &key, rest))
        }
        _ => Some(rest.to_vec()),
    };
    if let Some(bytes) = bytes {
        feed(&mut server, &bytes, chunk);
    }
    Outcome::Accepted
}

/// Seals `items` as the server's encrypted handshake flight, or after a
/// whole handshake as server application data, for a client to read.
pub(crate) fn client(input: &[u8]) -> Outcome {
    let (Some(peers), Some((&control, rest))) = (peers(), input.split_first()) else {
        return Outcome::Rejected;
    };
    let chunk = usize::from(control >> 2) + 1;
    if control & 3 == 0 {
        let Ok(mut client) = Connection::client(Arc::clone(&peers.client), rng(2)) else {
            return Outcome::Rejected;
        };
        let _ = client.take_output();
        feed(&mut client, rest, chunk);
        return Outcome::Accepted;
    }
    let Some(Exchange {
        mut client,
        mut server,
        reply,
        ..
    }) = exchange(peers)
    else {
        return Outcome::Rejected;
    };
    let (hello, _) = split_protected(&reply);
    let Some(suite) = server.cipher_suite() else {
        return Outcome::Rejected;
    };
    let bytes = match control & 3 {
        1 => {
            if client.receive(hello, NOW).is_err() {
                return Outcome::Rejected;
            }
            secret("SERVER_HANDSHAKE_TRAFFIC_SECRET").map(|key| seal(suite, &key, rest))
        }
        2 => {
            if client.receive(&reply, NOW).is_err()
                || server.receive(&client.take_output(), NOW).is_err()
                || client.receive(&server.take_output(), NOW).is_err()
            {
                return Outcome::Rejected;
            }
            secret("SERVER_TRAFFIC_SECRET_0").map(|key| seal(suite, &key, rest))
        }
        _ => {
            if client.receive(hello, NOW).is_err() {
                return Outcome::Rejected;
            }
            Some(rest.to_vec())
        }
    };
    if let Some(bytes) = bytes {
        feed(&mut client, &bytes, chunk);
    }
    Outcome::Accepted
}

/// Items that follow a whole handshake: a KeyUpdate that asks for one
/// back, a NewSessionTicket, application data, and close_notify.
const AFTER_HANDSHAKE: &[u8] = &[
    22, 0, 5, 24, 0, 0, 1, 1, //
    22, 0, 21, 4, 0, 0, 17, 0, 0, 0x1c, 0x20, 1, 2, 3, 4, 1, 0, 0, 4, 9, 9, 9, 9, 0, 0, //
    23, 0, 3, b'a', b'b', b'c', //
    21, 0, 2, 1, 0,
];

/// Seeds from one real handshake: the first flights as records, the
/// encrypted flights as items, and the items that follow a handshake.
fn seeds(role_is_server: bool) -> Vec<Vec<u8>> {
    let Some(peers) = peers() else {
        return Vec::new();
    };
    let Some(Exchange {
        mut client,
        server,
        hello,
        reply,
    }) = exchange(peers)
    else {
        return Vec::new();
    };
    let Some(suite) = server.cipher_suite() else {
        return Vec::new();
    };
    let (_, protected) = split_protected(&reply);
    let _ = client.receive(&reply, NOW);
    let flight = client.take_output();
    let (first, encrypted, raw) = if role_is_server {
        let items = secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
            .map(|key| open(suite, &key, &flight))
            .unwrap_or_default();
        (hello, items, flight)
    } else {
        let items = secret("SERVER_HANDSHAKE_TRAFFIC_SECRET")
            .map(|key| open(suite, &key, protected))
            .unwrap_or_default();
        (reply.clone(), items, protected.to_vec())
    };
    let seed = |control: u8, body: &[u8]| {
        let mut seed = vec![control];
        seed.extend_from_slice(body);
        seed
    };
    vec![
        seed(0xfc, &first),
        seed(0x0c, &first),
        seed(0xfd, &encrypted),
        seed(0x11, &encrypted),
        seed(0xfe, AFTER_HANDSHAKE),
        seed(0xff, &raw),
    ]
}

pub(crate) fn server_seeds() -> Vec<Vec<u8>> {
    seeds(true)
}

pub(crate) fn client_seeds() -> Vec<Vec<u8>> {
    seeds(false)
}

#[cfg(test)]
mod tests {
    use super::{Exchange, NOW, exchange, open, peers, seal, secret, split_protected};

    #[test]
    fn a_resealed_client_flight_completes_the_server_handshake() {
        let peers = peers().expect("peers");
        let Exchange {
            mut client,
            mut server,
            reply,
            ..
        } = exchange(peers).expect("exchange");
        let suite = server.cipher_suite().expect("suite");
        client.receive(&reply, NOW).expect("client reads the reply");
        let key = secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET").expect("secret");
        let items = open(suite, &key, &client.take_output());
        server
            .receive(&seal(suite, &key, &items), NOW)
            .expect("server reads the flight");
        assert!(server.is_connected());
    }

    #[test]
    fn a_resealed_server_flight_completes_the_client_handshake() {
        let peers = peers().expect("peers");
        let Exchange {
            mut client,
            server,
            reply,
            ..
        } = exchange(peers).expect("exchange");
        let suite = server.cipher_suite().expect("suite");
        let (hello, protected) = split_protected(&reply);
        client
            .receive(hello, NOW)
            .expect("client reads the ServerHello");
        let key = secret("SERVER_HANDSHAKE_TRAFFIC_SECRET").expect("secret");
        let items = open(suite, &key, protected);
        client
            .receive(&seal(suite, &key, &items), NOW)
            .expect("client reads the flight");
        assert!(client.is_connected());
    }
}
