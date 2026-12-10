//! TLS 1.3 handshakes in both roles, through `Connection` alone.
//!
//! The first input byte sets the run. Its high four bits plus one give how
//! many bytes each `receive` takes; bit 3 set gives both peers plain
//! certificates, and clear the extended certificates of `-xcert`, which
//! take their place, so both choices of a certificate run; and its low
//! three bits pick what the connection under test reads:
//!
//! 0. the rest as records, from its first flight on: the client's
//!    ClientHello for a server, the server's whole reply for a client,
//!    a HelloRetryRequest among the client's seeds;
//! 1. after a real first exchange, the rest sealed as its peer's encrypted
//!    handshake flight: the server's EncryptedExtensions through Finished
//!    for a client, the client's Certificate, CertificateVerify, and
//!    Finished for a server;
//! 2. after a whole real handshake, the rest sealed under the peer's first
//!    application traffic keys: KeyUpdate, NewSessionTicket, data, alerts;
//! 3. after a real first exchange, the rest as records where the encrypted
//!    flight belongs, unsealed;
//! 4. on a resumption with a ticket from a first handshake, the rest
//!    sealed as the server's resumed flight for a client, and as the
//!    client's 0-RTT data and EndOfEarlyData for a server;
//! 5. on the same resumption, the rest as records where those belong,
//!    unsealed;
//! 6. for a server alone, on a resumption with a stateful ticket of a
//!    server that keeps its sessions in its cache, allows 0-RTT data in
//!    its tickets and refuses it, the rest as records where the client's
//!    0-RTT data belongs, which that server skips up to a small
//!    `recv_max_early_data`;
//! 7. for a server alone, the rest as records from the first flight on,
//!    read by that stateful server, which also holds a SHA-384 TLS 1.3
//!    key beside a SHA-256 shared one, and by a server without a
//!    certificate that holds the SHA-384 key alone.
//!
//! The client asks for OCSP stapling and the server staples a response to
//! its certificate, so every seed carries `status_request` and a stapled
//! CertificateEntry.
//!
//! Sealed input is a list of items, each a content type, a 16-bit length,
//! and that many bytes; each becomes one record. Both peers draw from fixed
//! generators, keep their tickets and secrets in the harness, and seal
//! tickets under a fixed key, so every run repeats and the harness knows
//! the keys to seal under.

use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

use oxi_ssl_asn1::DateTime;
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_pkey::ed25519;
use oxi_ssl_tls::{
    AntiReplay, CertificateVerifier, CertifiedKey, ChainCheck, ChainChecks, CipherSuite,
    ClientAuth, ClientConfig, Connection, ContentType, Deframer, Error, ExtendedCertificate,
    ExternalPsk, KeyLog, NamedGroup, OcspStapler, Opener, ProtocolVersion, Sealer, ServerConfig,
    SessionStore, Ticket, TicketKey, TrafficSecret, UnixTime,
};
use oxi_ssl_x509::{Algorithm, AttributeValue, Certificate, CertificateBuilder, Name, Validity};

use super::Outcome;
use super::keys::FixedRng;
use crate::rng::Rng;

/// The clock both peers see.
const NOW: UnixTime = UnixTime(1_796_400_000);

/// The 0-RTT data a resuming client sends.
const EARLY_DATA: &[u8] = b"early data";

thread_local! {
    /// Secrets the peers logged in this thread's run, by label.
    static SECRETS: RefCell<Vec<(String, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    /// Tickets the client kept in this thread's run.
    static TICKETS: RefCell<Vec<Ticket>> = const { RefCell::new(Vec::new()) };
}

struct Secrets;

/// Takes every extended certificate's check, which the fuzzed offers
/// reach.
pub(crate) struct AnyCheck;

impl ChainChecks for AnyCheck {
    fn checked(&self, _index: usize, _check: &ChainCheck) -> Result<(), Error> {
        Ok(())
    }
}

impl KeyLog for Secrets {
    fn log(&self, label: &str, _client_random: &[u8; 32], secret: &[u8]) {
        SECRETS.with_borrow_mut(|secrets| secrets.push((label.into(), secret.to_vec())));
    }
}

/// A session store that lives as long as one run.
struct Tickets;

impl SessionStore for Tickets {
    fn put(&self, _server_name: Option<&str>, ticket: Ticket) {
        TICKETS.with_borrow_mut(|tickets| tickets.push(ticket));
    }

    fn take(&self, _server_name: Option<&str>) -> Option<Ticket> {
        TICKETS.with_borrow_mut(Vec::pop)
    }
}

/// Takes every ClientHello's 0-RTT data, so a run replays the same way.
struct FirstUse;

impl AntiReplay for FirstUse {
    fn first_use(&self, _client_random: &[u8; 32], _expires: UnixTime, _now: UnixTime) -> bool {
        true
    }
}

/// Staples an OCSPResponse { responseStatus tryLater } to every
/// certificate, as a server under `s_server -status_all` would.
pub(super) struct Staple;

impl OcspStapler for Staple {
    fn ocsp_responses(
        &self,
        chain: &[Certificate],
        _version: ProtocolVersion,
    ) -> Vec<Option<Vec<u8>>> {
        vec![Some(vec![0x30, 0x03, 0x0a, 0x01, 0x03]); chain.len()]
    }
}

/// Takes any certificate, so a run reaches every message after it.
struct AcceptAll;

impl CertificateVerifier for AcceptAll {
    fn verify(
        &self,
        _end_entity: &Certificate,
        _intermediates: &[Certificate],
        _ocsp_responses: &[Option<Vec<u8>>],
        _server_name: Option<&str>,
        _now: UnixTime,
    ) -> Result<(), Error> {
        Ok(())
    }
}

struct Peers {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    /// The server of mode 7 without a certificate.
    nocert: Arc<ServerConfig>,
}

/// The peers of a run: with plain certificates, or with extended ones.
fn peers(plain: bool) -> Option<&'static Peers> {
    static PLAIN: OnceLock<Option<Peers>> = OnceLock::new();
    static EXTENDED: OnceLock<Option<Peers>> = OnceLock::new();
    if plain {
        PLAIN.get_or_init(|| build(true)).as_ref()
    } else {
        EXTENDED.get_or_init(|| build(false)).as_ref()
    }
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

/// Every group the library runs, the five FFDHE groups among them.
fn every_group() -> Vec<NamedGroup> {
    NamedGroup::ALL
        .iter()
        .copied()
        .filter(|group| group.is_supported())
        .collect()
}

/// A client that offers every group but sends an X25519 share, keeps
/// tickets, offers 0-RTT data, sends GREASE values, offers a
/// `max_fragment_length`, names a certificate authority, pads its records
/// and answers a CertificateRequest with its certificate; and a server
/// that takes every group in one tuple, so the X25519 share serves, asks
/// for a client certificate, issues tickets under a fixed key, takes 0-RTT
/// data, pads its records, and serves its certificate, so the fuzzed
/// records carry padding to strip and the fuzzed offers reach the
/// authorities' reading. Unless `plain`, each side's certificate is an
/// extended one, so the fuzzed offers reach the checks too.
fn build(plain: bool) -> Option<Peers> {
    let verifier: Arc<dyn CertificateVerifier> = Arc::new(AcceptAll);
    let mut client = ClientConfig::builder(Arc::clone(&verifier));
    client = if plain {
        client.client_certificate(identity(2)?)
    } else {
        client.extended_client_certificates(
            vec![ExtendedCertificate::new(identity(2)?, Vec::new())],
            Arc::new(AnyCheck),
        )
    };
    let client = client
        .groups(&every_group())
        .key_shares(&[NamedGroup::X25519])
        .server_name("localhost")
        .alpn_protocols(&[b"h2", b"http/1.1"])
        .certificate_authorities(&[identity(5)?.chain().first()?.clone()])
        .session_store(Arc::new(Tickets))
        .early_data(true)
        .status_request(true)
        .grease(true)
        .max_fragment_length(4096)
        .record_padding(64, 32)
        .key_log(Arc::new(Secrets))
        .build()
        .ok()?;
    let authority = identity(5)?.chain().first()?.clone();
    let mut server = ServerConfig::builder(vec![identity(1)?]);
    if !plain {
        server = server.extended_certificates(
            vec![ExtendedCertificate::new(identity(1)?, Vec::new())],
            Arc::new(AnyCheck),
        );
    }
    let server = server
        .groups(&every_group())
        .server_preference(true)
        .prioritize_chacha(true)
        .certificate_authorities(&[authority])
        .record_padding(32, 16)
        .alpn_protocols(&[b"http/1.1"])
        .client_auth(ClientAuth::Optional(verifier))
        .ticket_key(TicketKey::new([7; 16], &[9; 32]))
        .max_early_data(1 << 14)
        .anti_replay(Arc::new(FirstUse))
        .ocsp_stapler(Arc::new(Staple))
        .key_log(Arc::new(Secrets))
        .build()
        .ok()?;
    let nocert = ServerConfig::builder(Vec::new())
        .groups(&every_group())
        .tls13_psk(sha384()?)
        .key_log(Arc::new(Secrets))
        .build()
        .ok()?;
    Some(Peers {
        client: Arc::new(client),
        server: Arc::new(server),
        nocert: Arc::new(nocert),
    })
}

/// The SHA-384 TLS 1.3 key of the servers of modes 6 and 7.
fn sha384() -> Option<ExternalPsk> {
    ExternalPsk::with_suite(
        b"Client_identity",
        &[0x38; 48],
        CipherSuite::Aes256GcmSha384,
    )
    .ok()
}

/// The stateful server of modes 6 and 7, made anew for each run, so its
/// session cache starts empty and every run repeats.
fn stateful() -> Option<Arc<ServerConfig>> {
    let config = ServerConfig::builder(vec![identity(1)?])
        .groups(&every_group())
        .alpn_protocols(&[b"http/1.1"])
        .ticket_key(TicketKey::new([7; 16], &[9; 32]))
        .stateful_tickets(true)
        .session_id_prefix(b"oxi")
        .session_cache_size(4)
        .max_early_data(1 << 14)
        .accept_early_data(false)
        .recv_max_early_data(64)
        .tls13_psk(sha384()?)
        .psk(ExternalPsk::new(b"Client_identity", &[0x5c; 32]).ok()?)
        .key_log(Arc::new(Secrets))
        .build()
        .ok()?;
    Some(Arc::new(config))
}

fn rng(seed: u64) -> Box<FixedRng> {
    Box::new(FixedRng(Rng::new(seed)))
}

fn client(peers: &Peers, seed: u64) -> Option<Connection> {
    Connection::client(Arc::clone(&peers.client), rng(seed), NOW).ok()
}

fn server(peers: &Peers, seed: u64) -> Connection {
    Connection::server(Arc::clone(&peers.server), rng(seed))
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
    while peer.read_early_data(&mut buffer) > 0 {}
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

/// A fresh first exchange, with this thread's secrets and tickets cleared.
fn exchange(peers: &Peers) -> Option<Exchange> {
    SECRETS.with_borrow_mut(Vec::clear);
    TICKETS.with_borrow_mut(Vec::clear);
    let mut client = client(peers, 2)?;
    let mut server = server(peers, 1);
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

/// A resumption: a whole first handshake that leaves the client a ticket,
/// then a second client that offers it with 0-RTT data. The ClientHello
/// and the early data are split apart, and nothing is delivered yet.
struct Resumption {
    client: Connection,
    server: Connection,
    hello: Vec<u8>,
    early: Vec<u8>,
}

fn resumption(peers: &Peers) -> Option<Resumption> {
    resumption_with(peers, &peers.server)
}

/// [`resumption`] with `config`'s server on both handshakes.
fn resumption_with(peers: &Peers, config: &Arc<ServerConfig>) -> Option<Resumption> {
    SECRETS.with_borrow_mut(Vec::clear);
    TICKETS.with_borrow_mut(Vec::clear);
    let mut client = self::client(peers, 2)?;
    let mut server = Connection::server(Arc::clone(config), rng(1));
    server.receive(&client.take_output(), NOW).ok()?;
    client.receive(&server.take_output(), NOW).ok()?;
    server.receive(&client.take_output(), NOW).ok()?;
    client.receive(&server.take_output(), NOW).ok()?;
    let mut again = self::client(peers, 3)?;
    let _ = again.send_early_data(EARLY_DATA);
    let first = again.take_output();
    let (hello, early) = split_protected(&first);
    Some(Resumption {
        client: again,
        server: Connection::server(Arc::clone(config), rng(4)),
        hello: hello.to_vec(),
        early: early.to_vec(),
    })
}

/// Servers that answer the client of mode 0 with a HelloRetryRequest: one
/// that takes only P-256 and one that takes only ffdhe2048, so the
/// client's X25519 share does not serve and its second ClientHello and the
/// ServerHello carry an EC or an FFDHE share, and one that starts every
/// handshake with a cookie, as `s_server -stateless` does.
fn retry_servers() -> Option<[Connection; 3]> {
    let group = |group: NamedGroup| {
        ServerConfig::builder(vec![identity(1)?])
            .groups(&[group])
            .key_log(Arc::new(Secrets))
            .build()
            .ok()
    };
    let p256 = group(NamedGroup::Secp256r1)?;
    let ffdhe = group(NamedGroup::Ffdhe2048)?;
    let cookie = ServerConfig::builder(vec![identity(1)?])
        .hello_retry_cookie(true)
        .key_log(Arc::new(Secrets))
        .build()
        .ok()?;
    Some([p256, ffdhe, cookie].map(|config| Connection::server(Arc::new(config), rng(1))))
}

/// Each HelloRetryRequest the client of mode 0 draws, alone and followed
/// by the server's reply to the second ClientHello.
fn retry_flights(peers: &Peers) -> Vec<Vec<u8>> {
    let mut flights = Vec::new();
    for mut server in retry_servers().into_iter().flatten() {
        let Some(mut client) = client(peers, 2) else {
            continue;
        };
        if server.receive(&client.take_output(), NOW).is_err() {
            continue;
        }
        let retry = server.take_output();
        if client.receive(&retry, NOW).is_err()
            || server.receive(&client.take_output(), NOW).is_err()
        {
            continue;
        }
        let reply = server.take_output();
        flights.push(retry.clone());
        flights.push([retry, reply].concat());
    }
    flights
}

/// The first byte's bytes per `receive`, whether the peers' certificates
/// are plain, and mode, and the rest.
fn split_control(input: &[u8]) -> Option<(usize, bool, u8, &[u8])> {
    let (&control, rest) = input.split_first()?;
    Some((
        usize::from(control >> 4) + 1,
        control & 8 != 0,
        control & 7,
        rest,
    ))
}

/// Seals `items` as the client's encrypted handshake flight, its 0-RTT
/// data, or after a whole handshake as client application data, for a
/// server to read.
pub(crate) fn server_role(input: &[u8]) -> Outcome {
    let Some((chunk, plain, mode, rest)) = split_control(input) else {
        return Outcome::Rejected;
    };
    let Some(peers) = peers(plain) else {
        return Outcome::Rejected;
    };
    match mode {
        1..=3 => {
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
            let bytes = match mode {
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
        }
        4 | 5 => {
            let Some(Resumption {
                mut server, hello, ..
            }) = resumption(peers)
            else {
                return Outcome::Rejected;
            };
            if server.receive(&hello, NOW).is_err() {
                return Outcome::Rejected;
            }
            let bytes = match (mode, server.cipher_suite()) {
                (4, Some(suite)) => {
                    secret("CLIENT_EARLY_TRAFFIC_SECRET").map(|key| seal(suite, &key, rest))
                }
                _ => Some(rest.to_vec()),
            };
            if let Some(bytes) = bytes {
                feed(&mut server, &bytes, chunk);
            }
        }
        6 => {
            let Some(Resumption {
                mut server, hello, ..
            }) = stateful().and_then(|config| resumption_with(peers, &config))
            else {
                return Outcome::Rejected;
            };
            if server.receive(&hello, NOW).is_err() {
                return Outcome::Rejected;
            }
            feed(&mut server, rest, chunk);
        }
        7 => {
            for config in stateful().iter().chain([&peers.nocert]) {
                let mut server = Connection::server(Arc::clone(config), rng(1));
                feed(&mut server, rest, chunk);
            }
        }
        _ => {
            let mut server = server(peers, 1);
            feed(&mut server, rest, chunk);
            cli_hello(rest);
        }
    }
    Outcome::Accepted
}

/// The ClientHello reader of `oxi-ssl s_server`, which lists what a
/// client offered, fed the same records, and the bytes as a ClientHello
/// body.
fn cli_hello(records: &[u8]) {
    let mut capture = oxi_ssl_cli::net::hello::Capture::default();
    let mut rest = records;
    while let Some(header) = rest.get(..5) {
        let len = 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
        let Some(record) = rest.get(..len) else {
            break;
        };
        capture.record(record);
        rest = rest.get(len..).unwrap_or_default();
    }
    let _ = capture.offer();
    let _ = oxi_ssl_cli::net::hello::parse(records);
}

/// Seals `items` as the server's encrypted handshake flight, its resumed
/// flight, or after a whole handshake as server application data, for a
/// client to read.
pub(crate) fn client_role(input: &[u8]) -> Outcome {
    let Some((chunk, plain, mode, rest)) = split_control(input) else {
        return Outcome::Rejected;
    };
    let Some(peers) = peers(plain) else {
        return Outcome::Rejected;
    };
    match mode {
        1..=3 => {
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
            let bytes = match mode {
                1 => client
                    .receive(hello, NOW)
                    .ok()
                    .and_then(|()| secret("SERVER_HANDSHAKE_TRAFFIC_SECRET"))
                    .map(|key| seal(suite, &key, rest)),
                2 => {
                    if client.receive(&reply, NOW).is_err()
                        || server.receive(&client.take_output(), NOW).is_err()
                        || client.receive(&server.take_output(), NOW).is_err()
                    {
                        return Outcome::Rejected;
                    }
                    secret("SERVER_TRAFFIC_SECRET_0").map(|key| seal(suite, &key, rest))
                }
                _ => client.receive(hello, NOW).ok().map(|()| rest.to_vec()),
            };
            if let Some(bytes) = bytes {
                feed(&mut client, &bytes, chunk);
            }
        }
        4 | 5 => {
            let Some(Resumption {
                mut client,
                mut server,
                hello,
                early,
            }) = resumption(peers)
            else {
                return Outcome::Rejected;
            };
            let _ = server.receive(&hello, NOW);
            let _ = server.receive(&early, NOW);
            let reply = server.take_output();
            let (server_hello, _) = split_protected(&reply);
            let (Some(suite), Ok(())) = (server.cipher_suite(), client.receive(server_hello, NOW))
            else {
                return Outcome::Rejected;
            };
            let bytes = if mode == 4 {
                secret("SERVER_HANDSHAKE_TRAFFIC_SECRET").map(|key| seal(suite, &key, rest))
            } else {
                Some(rest.to_vec())
            };
            if let Some(bytes) = bytes {
                feed(&mut client, &bytes, chunk);
            }
        }
        _ => {
            let Some(mut client) = client(peers, 2) else {
                return Outcome::Rejected;
            };
            let _ = client.take_output();
            feed(&mut client, rest, chunk);
        }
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

/// 0-RTT data, then EndOfEarlyData.
const EARLY_ITEMS: &[u8] = &[
    23, 0, 10, b'e', b'a', b'r', b'l', b'y', b' ', b'd', b'a', b't', b'a', //
    22, 0, 4, 5, 0, 0, 0,
];

/// A seed of extended certificates; [`seeds`] adds each again with plain
/// ones.
fn seed(mode: u8, chunk_bits: u8, body: &[u8]) -> Vec<u8> {
    let mut seed = vec![chunk_bits << 4 | mode];
    seed.extend_from_slice(body);
    seed
}

/// Seeds from real handshakes: the first flights as records, the
/// encrypted flights as items, the items that follow a handshake, and the
/// resumed flights; each for the peers of extended certificates and again
/// for those of plain ones, whose flights are the same.
fn seeds(role_is_server: bool) -> Vec<Vec<u8>> {
    let extended = extended_seeds(role_is_server);
    let plain = extended.iter().map(|seed| {
        let mut seed = seed.clone();
        if let Some(control) = seed.first_mut() {
            *control |= 8;
        }
        seed
    });
    let mut seeds = extended.clone();
    seeds.extend(plain);
    seeds
}

/// [`seeds`] for the peers of extended certificates.
fn extended_seeds(role_is_server: bool) -> Vec<Vec<u8>> {
    let Some(peers) = peers(false) else {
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
    let mut seeds = vec![
        seed(0, 15, &first),
        seed(0, 1, &first),
        seed(1, 15, &encrypted),
        seed(1, 2, &encrypted),
        seed(2, 15, AFTER_HANDSHAKE),
        seed(3, 15, &raw),
    ];
    if role_is_server {
        seeds.extend(ffdhe_hello().map(|hello| seed(0, 15, &hello)));
    } else {
        seeds.extend(
            retry_flights(peers)
                .iter()
                .map(|flight| seed(0, 15, flight)),
        );
    }
    if let Some(Resumption {
        mut server,
        hello,
        early,
        ..
    }) = resumption(peers)
    {
        if role_is_server {
            seeds.push(seed(0, 15, &[hello.as_slice(), early.as_slice()].concat()));
            seeds.push(seed(4, 15, EARLY_ITEMS));
            seeds.push(seed(5, 15, &early));
            if let Some(stateful) = stateful().and_then(|config| resumption_with(peers, &config)) {
                seeds.push(seed(6, 15, &stateful.early));
                seeds.push(seed(7, 15, &stateful.hello));
            }
            seeds.extend(sha384_hello().map(|hello| seed(7, 15, &hello)));
        } else if server.receive(&hello, NOW).is_ok() {
            let _ = server.receive(&early, NOW);
            let reply = server.take_output();
            let (_, resumed) = split_protected(&reply);
            if let (Some(suite), Some(key)) = (
                server.cipher_suite(),
                secret("SERVER_HANDSHAKE_TRAFFIC_SECRET"),
            ) {
                seeds.push(seed(4, 15, &open(suite, &key, resumed)));
            }
            seeds.push(seed(5, 15, resumed));
        }
    }
    seeds
}

/// The first ClientHello of a client that offers the SHA-384 TLS 1.3 key
/// of the servers of mode 7.
fn sha384_hello() -> Option<Vec<u8>> {
    let config = ClientConfig::builder(Arc::new(AcceptAll))
        .tls13_psk(sha384()?)
        .build()
        .ok()?;
    let mut client = Connection::client(Arc::new(config), rng(6), NOW).ok()?;
    Some(client.take_output())
}

/// The first ClientHello of a client that shares ffdhe2048 alone, which
/// the server of mode 0 answers with an FFDHE share of its own.
fn ffdhe_hello() -> Option<Vec<u8>> {
    let config = ClientConfig::builder(Arc::new(AcceptAll))
        .groups(&[NamedGroup::Ffdhe2048])
        .key_shares(&[NamedGroup::Ffdhe2048])
        .build()
        .ok()?;
    let mut client = Connection::client(Arc::new(config), rng(5), NOW).ok()?;
    Some(client.take_output())
}

pub(crate) fn server_seeds() -> Vec<Vec<u8>> {
    seeds(true)
}

pub(crate) fn client_seeds() -> Vec<Vec<u8>> {
    seeds(false)
}

#[cfg(test)]
mod tests {
    use super::{
        Exchange, NOW, NamedGroup, Resumption, client, exchange, ffdhe_hello, open, peers,
        resumption, retry_flights, seal, secret, server, split_protected,
    };

    #[test]
    fn the_ffdhe_hello_draws_an_ffdhe_share_from_the_server() {
        let peers = peers(false).expect("peers");
        let mut server = server(peers, 1);
        let hello = ffdhe_hello().expect("a ClientHello");
        server.receive(&hello, NOW).expect("a ServerHello");
        assert_eq!(server.group(), Some(NamedGroup::Ffdhe2048));
    }

    #[test]
    fn the_retry_seeds_take_the_client_past_a_hello_retry_request() {
        let peers = peers(false).expect("peers");
        let flights = retry_flights(peers);
        assert_eq!(flights.len(), 6, "a HelloRetryRequest from each server");
        for flight in flights {
            let mut client = client(peers, 2).expect("client");
            let _ = client.take_output();
            client
                .receive(&flight, NOW)
                .expect("the client reads the flight");
            assert!(client.hello_retried());
            assert!(!client.take_output().is_empty(), "no second ClientHello");
        }
    }

    #[test]
    fn a_resealed_client_flight_completes_the_server_handshake() {
        let peers = peers(false).expect("peers");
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
        let peers = peers(false).expect("peers");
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

    #[test]
    fn a_second_client_resumes_with_early_data() {
        let peers = peers(false).expect("peers");
        let Resumption {
            mut client,
            mut server,
            hello,
            early,
        } = resumption(peers).expect("resumption");
        assert!(!early.is_empty(), "no 0-RTT records");
        server
            .receive(&hello, NOW)
            .expect("server reads the ClientHello");
        server
            .receive(&early, NOW)
            .expect("server reads the early data");
        client
            .receive(&server.take_output(), NOW)
            .expect("client reads the resumed flight");
        assert!(client.is_resumed());
    }
}
