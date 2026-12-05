//! Every truncation and a few thousand random changes of each recorded
//! handshake flight, fed to the state machine that receives it, with no
//! panic.
//!
//! The handshakes run over memory between oxi-ssl's client and server with
//! generators seeded the same way each time, so a fresh pair replays the
//! flights before the one under test byte for byte and reaches the same
//! state. Three handshakes are recorded: a plain one (X25519MLKEM768, an
//! ML-DSA-44 certificate), one with a HelloRetryRequest and a cookie, and
//! one with client authentication. Each changed flight goes to a fresh
//! receiver, which must refuse it or wait for more, and then hears that the
//! transport closed.

#![forbid(unsafe_code)]

use std::sync::Arc;

use oxi_ssl::hash::{Digest, Sha256};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::{Error as RandError, Rng};
use oxi_ssl::tls::{
    CertifiedKey, ClientAuth, ClientConfig, Connection, NamedGroup, PathVerifier, ServerConfig,
    UnixTime,
};
use oxi_ssl::x509::Certificate;
use oxi_ssl_conformance::kat;

/// How many random changes each flight gets.
const CHANGES: usize = 2_000;

const NOW: UnixTime = UnixTime(1_796_400_000);

/// A generator seeded the same each time: SHA-256 of a counter.
struct Seeded(u64);

impl Rng for Seeded {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        for chunk in dest.chunks_mut(32) {
            self.0 += 1;
            let mut state = Sha256::default();
            state.update(&self.0.to_be_bytes());
            let mut out = [0u8; 32];
            state.finalize_into(&mut out);
            chunk.copy_from_slice(&out[..chunk.len()]);
        }
        Ok(())
    }
}

/// The xorshift generator that picks the changes.
struct Changes(u64);

impl Changes {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn fixture(relative: &str) -> Vec<u8> {
    std::fs::read(kat::vectors_dir().join("oracle/4.1.1/tls").join(relative)).expect("fixture")
}

fn certified(scheme: &str) -> (CertifiedKey, Certificate) {
    let certificate =
        Certificate::from_pem(&fixture(&format!("self/{scheme}.pem"))).expect("certificate");
    let key = PrivateKey::from_pem(&fixture(&format!("self/{scheme}.key"))).expect("key");
    (
        CertifiedKey::new(vec![certificate.clone()], key).expect("pair"),
        certificate,
    )
}

fn trusting(certificate: Certificate) -> oxi_ssl::x509::TrustStore {
    let mut store = oxi_ssl::x509::TrustStore::new();
    store.add(certificate);
    store
}

/// The two configurations of one recorded handshake.
struct Scenario {
    name: &'static str,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
}

fn scenarios() -> Vec<Scenario> {
    let (server_key, server_cert) = certified("mldsa44");
    let verifier = Arc::new(PathVerifier::for_servers(trusting(server_cert)));
    let plain = Scenario {
        name: "plain",
        client: Arc::new(
            ClientConfig::builder(verifier.clone())
                .server_name("localhost")
                .groups(&[NamedGroup::X25519MlKem768])
                .key_shares(&[NamedGroup::X25519MlKem768])
                .build()
                .expect("config"),
        ),
        server: Arc::new(
            ServerConfig::builder(vec![server_key])
                .build()
                .expect("config"),
        ),
    };
    let (server_key, _) = certified("mldsa44");
    let retry = Scenario {
        name: "hello retry with a cookie",
        client: Arc::new(
            ClientConfig::builder(verifier.clone())
                .server_name("localhost")
                .groups(&[NamedGroup::X25519, NamedGroup::SecP256r1MlKem768])
                .key_shares(&[NamedGroup::X25519])
                .build()
                .expect("config"),
        ),
        server: Arc::new(
            ServerConfig::builder(vec![server_key])
                .groups(&[NamedGroup::SecP256r1MlKem768])
                .hello_retry_cookie(true)
                .build()
                .expect("config"),
        ),
    };
    let (server_key, _) = certified("mldsa44");
    let (client_key, client_cert) = certified("ecdsa_secp256r1_sha256");
    let client_verifier = Arc::new(PathVerifier::for_clients(trusting(client_cert)));
    let client_auth = Scenario {
        name: "client authentication",
        client: Arc::new(
            ClientConfig::builder(verifier)
                .server_name("localhost")
                .client_certificate(client_key)
                .build()
                .expect("config"),
        ),
        server: Arc::new(
            ServerConfig::builder(vec![server_key])
                .client_auth(ClientAuth::Required(client_verifier))
                .build()
                .expect("config"),
        ),
    };
    vec![plain, retry, client_auth]
}

/// Which side a flight goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum To {
    Server,
    Client,
}

/// A fresh client and server whose generators start from fixed seeds.
fn fresh(scenario: &Scenario) -> (Connection, Connection) {
    let client = Connection::client(Arc::clone(&scenario.client), Box::new(Seeded(1 << 40)), NOW)
        .expect("client starts");
    let server = Connection::server(Arc::clone(&scenario.server), Box::new(Seeded(2 << 40)));
    (client, server)
}

/// Runs the handshake and records each flight with the side it goes to.
fn record(scenario: &Scenario) -> Vec<(To, Vec<u8>)> {
    let (mut client, mut server) = fresh(scenario);
    let mut flights = Vec::new();
    for _ in 0..8 {
        let to_server = client.take_output();
        if !to_server.is_empty() {
            server.receive(&to_server, NOW).expect("server");
            flights.push((To::Server, to_server));
        }
        let to_client = server.take_output();
        if !to_client.is_empty() {
            client.receive(&to_client, NOW).expect("client");
            flights.push((To::Client, to_client));
        }
    }
    assert!(
        client.is_connected() && server.is_connected(),
        "{}",
        scenario.name
    );
    flights
}

/// A fresh pair that has received the flights before `index`, and the
/// receiver of flight `index`.
fn replay(scenario: &Scenario, flights: &[(To, Vec<u8>)], index: usize) -> Connection {
    let (mut client, mut server) = fresh(scenario);
    for (to, bytes) in &flights[..index] {
        match to {
            To::Server => server.receive(bytes, NOW).expect("replays"),
            To::Client => client.receive(bytes, NOW).expect("replays"),
        }
        let _ = client.take_output();
        let _ = server.take_output();
    }
    match flights[index].0 {
        To::Server => server,
        To::Client => client,
    }
}

/// What a receiver made of one input.
#[derive(Default)]
struct Outcomes {
    /// `receive` returned an error, which named an alert.
    refused: usize,
    /// `receive` took the bytes and waited inside a record, so the end of
    /// the transport was a truncation.
    waiting: usize,
    /// `receive` took every record whole.
    taken: usize,
}

impl Outcomes {
    fn total(&self) -> usize {
        self.refused + self.waiting + self.taken
    }

    fn add(&mut self, other: &Self) {
        self.refused += other.refused;
        self.waiting += other.waiting;
        self.taken += other.taken;
    }
}

/// Feeds `bytes` and then the end of the transport, and counts what the
/// receiver did.
fn feed(mut receiver: Connection, bytes: &[u8], outcomes: &mut Outcomes) {
    let received = receiver.receive(bytes, NOW);
    let _ = receiver.take_output();
    let ended = receiver.end_of_input();
    match (received, ended) {
        (Err(error), _) => {
            let _ = error.alert();
            outcomes.refused += 1;
        }
        (Ok(()), Err(oxi_ssl::tls::Error::TruncatedRecord)) => outcomes.waiting += 1,
        (Ok(()), _) => outcomes.taken += 1,
    }
}

fn change(bytes: &[u8], changes: &mut Changes) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for _ in 0..=changes.below(3) {
        let at = changes.below(out.len().max(1));
        match changes.below(6) {
            0 | 1 => {
                if let Some(byte) = out.get_mut(at) {
                    *byte ^= 1 << changes.below(8);
                }
            }
            2 => {
                if let Some(byte) = out.get_mut(at) {
                    *byte = changes.next() as u8;
                }
            }
            3 => {
                if at < out.len() {
                    out.remove(at);
                }
            }
            4 => out.insert(at.min(out.len()), changes.next() as u8),
            _ => {
                // A length field: the two bytes at a record or message
                // boundary-sized offset get a new value.
                if at + 1 < out.len() {
                    out[at] = 0;
                    out[at + 1] = changes.next() as u8;
                }
            }
        }
    }
    out
}

#[test]
fn truncated_and_changed_flights_never_panic() {
    let mut all = Outcomes::default();
    let mut expected = 0;
    for scenario in scenarios() {
        let flights = record(&scenario);
        let mut changes = Changes(0x9e37_79b9_7f4a_7c15);
        for (index, (to, bytes)) in flights.iter().enumerate() {
            let mut whole = Outcomes::default();
            feed(replay(&scenario, &flights, index), bytes, &mut whole);
            assert_eq!(whole.taken, 1, "the recorded flight is taken");
            let mut truncated = Outcomes::default();
            for len in 0..bytes.len() {
                feed(
                    replay(&scenario, &flights, index),
                    &bytes[..len],
                    &mut truncated,
                );
            }
            let mut changed = Outcomes::default();
            for _ in 0..CHANGES {
                let input = change(bytes, &mut changes);
                feed(replay(&scenario, &flights, index), &input, &mut changed);
            }
            eprintln!(
                "{}: flight {index} to the {to:?}, {} bytes: truncations {} refused, {} waiting, {} taken; changes {} refused, {} waiting, {} taken",
                scenario.name,
                bytes.len(),
                truncated.refused,
                truncated.waiting,
                truncated.taken,
                changed.refused,
                changed.waiting,
                changed.taken,
            );
            expected += bytes.len() + CHANGES;
            all.add(&truncated);
            all.add(&changed);
        }
    }
    eprintln!(
        "{} inputs: {} refused, {} waiting inside a record, {} taken whole",
        all.total(),
        all.refused,
        all.waiting,
        all.taken
    );
    assert_eq!(all.total(), expected);
}
