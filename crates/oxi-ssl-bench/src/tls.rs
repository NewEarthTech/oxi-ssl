//! TLS rows: whole handshakes in memory with one side's work excluded, so
//! the gate counts each role on its own; record protection at TLS record
//! sizes; and handshake loops over loopback TCP to run against `openssl
//! s_server` and `openssl s_time`.

use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::tls::{
    CertifiedKey, CipherSuite, ClientConfig, Connection, NamedGroup, PathVerifier, ProtocolVersion,
    ServerConfig, Stream, Tls12CipherSuite, UnixTime,
};
use oxi_ssl::x509::{Certificate, TrustStore};

use crate::bench_excluded;
use crate::ops::{Op, fixture, op};
use crate::rng::Seeded;

/// The time every in-memory handshake runs at, inside the fixtures'
/// validity.
const NOW: UnixTime = UnixTime(1_796_400_000);

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../oxi-ssl-conformance/vectors/oracle/4.1.1/tls/self/"
);

pub struct TlsConfig {
    pub name: &'static str,
    tls12: Option<Tls12CipherSuite>,
    group: NamedGroup,
    /// The file stem of the self-signed certificate and key under
    /// [`FIXTURES`].
    certificate: &'static str,
    /// Whether the gate averages several handshakes, because the server's
    /// hedged ML-DSA signature takes a random number of attempts.
    hedged: bool,
}

pub const CONFIGS: [TlsConfig; 6] = [
    TlsConfig {
        name: "tls13-X25519MLKEM768-ML-DSA-65",
        tls12: None,
        group: NamedGroup::X25519MlKem768,
        certificate: "mldsa65",
        hedged: true,
    },
    TlsConfig {
        name: "tls13-X25519MLKEM768-P-256",
        tls12: None,
        group: NamedGroup::X25519MlKem768,
        certificate: "ecdsa_secp256r1_sha256",
        hedged: false,
    },
    TlsConfig {
        name: "tls13-X25519-P-256",
        tls12: None,
        group: NamedGroup::X25519,
        certificate: "ecdsa_secp256r1_sha256",
        hedged: false,
    },
    TlsConfig {
        name: "tls13-X25519-RSA-2048",
        tls12: None,
        group: NamedGroup::X25519,
        certificate: "rsa_pss_rsae",
        hedged: false,
    },
    TlsConfig {
        name: "tls12-ECDHE-ECDSA-AES128-GCM-SHA256",
        tls12: Some(Tls12CipherSuite::EcdheEcdsaAes128GcmSha256),
        group: NamedGroup::X25519,
        certificate: "ecdsa_secp256r1_sha256",
        hedged: false,
    },
    TlsConfig {
        name: "tls12-ECDHE-RSA-AES128-GCM-SHA256",
        tls12: Some(Tls12CipherSuite::EcdheRsaAes128GcmSha256),
        group: NamedGroup::X25519,
        certificate: "rsa_pss_rsae",
        hedged: false,
    },
];

pub fn config(name: &str) -> Result<&'static TlsConfig, String> {
    CONFIGS
        .iter()
        .find(|config| config.name == name)
        .ok_or_else(|| format!("no TLS configuration named {name}; see `tls-configs`"))
}

fn pem(stem: &str) -> (&'static [u8], &'static [u8]) {
    match stem {
        "mldsa65" => (
            fixture!("tls/self/mldsa65.pem"),
            fixture!("tls/self/mldsa65.key"),
        ),
        "ecdsa_secp256r1_sha256" => (
            fixture!("tls/self/ecdsa_secp256r1_sha256.pem"),
            fixture!("tls/self/ecdsa_secp256r1_sha256.key"),
        ),
        _ => (
            fixture!("tls/self/rsa_pss_rsae.pem"),
            fixture!("tls/self/rsa_pss_rsae.key"),
        ),
    }
}

impl TlsConfig {
    /// A tab-separated line for `scripts/perf.py`: the name, the protocol
    /// version, the group, the certificate and key files, and the TLS 1.2
    /// suite.
    pub fn describe(&self) -> String {
        let version = if self.tls12.is_some() { "1.2" } else { "1.3" };
        let suite = self.tls12.map_or("-", Tls12CipherSuite::openssl_name);
        format!(
            "{}\t{version}\t{}\t{FIXTURES}{cert}.pem\t{FIXTURES}{cert}.key\t{suite}",
            self.name,
            self.group,
            cert = self.certificate,
        )
    }

    fn versions(&self) -> &'static [ProtocolVersion] {
        if self.tls12.is_some() {
            &[ProtocolVersion::Tls12]
        } else {
            &[ProtocolVersion::Tls13]
        }
    }

    pub fn client(&self) -> Result<ClientConfig, String> {
        let (certificate, _) = pem(self.certificate);
        let mut store = TrustStore::new();
        store.add(Certificate::from_pem(certificate).map_err(|err| err.to_string())?);
        // P-256 is offered too, as every OpenSSL client offers it: TLS 1.2
        // takes an ECDSA certificate only on a curve the client lists.
        let mut builder = ClientConfig::builder(Arc::new(PathVerifier::for_servers(store)))
            .server_name("localhost")
            .protocol_versions(self.versions())
            .groups(&[self.group, NamedGroup::Secp256r1])
            .key_shares(&[self.group]);
        if let Some(suite) = self.tls12 {
            builder = builder.tls12_cipher_suites(&[suite]);
        }
        builder.build().map_err(|err| err.to_string())
    }

    pub fn server(&self) -> Result<ServerConfig, String> {
        self.server_with(&[])
    }

    fn server_with(&self, suites: &[CipherSuite]) -> Result<ServerConfig, String> {
        let (certificate, key) = pem(self.certificate);
        let certificate = Certificate::from_pem(certificate).map_err(|err| err.to_string())?;
        let key = PrivateKey::from_pem(key).map_err(|err| err.to_string())?;
        let certified = CertifiedKey::new(vec![certificate], key).map_err(|err| err.to_string())?;
        let mut builder = ServerConfig::builder(vec![certified]).groups(&[self.group]);
        if !suites.is_empty() {
            builder = builder.cipher_suites(suites);
        }
        builder.build().map_err(|err| err.to_string())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

/// Runs `work` measured when `measured` holds, and inside
/// [`bench_excluded`] when it does not.
fn side<R>(measured: bool, work: impl FnOnce() -> R) -> R {
    if measured {
        work()
    } else {
        bench_excluded(work)
    }
}

/// One whole handshake over memory, with the work of the role other than
/// `role` excluded from the measurement.
fn handshake(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>, role: Role, seed: u64) {
    let is_client = role == Role::Client;
    let mut client = side(is_client, || {
        Connection::client(Arc::clone(client), Box::new(Seeded::new(seed)), NOW)
    })
    .expect("client");
    let mut server = side(!is_client, || {
        Connection::server(Arc::clone(server), Box::new(Seeded::new(!seed)))
    });
    while client.is_handshaking() || server.is_handshaking() {
        let to_server = side(is_client, || client.take_output());
        side(!is_client, || server.receive(&to_server, NOW)).expect("server");
        let to_client = side(!is_client, || server.take_output());
        side(is_client, || client.receive(&to_client, NOW)).expect("client");
    }
    side(is_client, || drop(client));
    side(!is_client, || drop(server));
}

fn handshake_ops(ops: &mut Vec<Op>) {
    for config in &CONFIGS {
        for (role, label) in [(Role::Client, "client"), (Role::Server, "server")] {
            ops.push(op(
                format!("tls/{}/{label}", config.name),
                0,
                if config.hedged { 8 } else { 1 },
                "tls",
                move || {
                    let client = Arc::new(config.client().expect("client config"));
                    let server = Arc::new(config.server().expect("server config"));
                    let mut seed = 0u64;
                    Box::new(move || {
                        seed += 1;
                        handshake(&client, &server, role, seed);
                    })
                },
            ));
        }
    }
}

/// A client and server connected over memory with TLS 1.3, X25519, and a
/// P-256 certificate, under `suite`.
fn connected(suite: CipherSuite) -> (Connection, Connection) {
    let config = &CONFIGS[2];
    let client = config.client().expect("client config");
    let server = config.server_with(&[suite]).expect("server config");
    let mut client =
        Connection::client(Arc::new(client), Box::new(Seeded::new(1)), NOW).expect("client");
    let mut server = Connection::server(Arc::new(server), Box::new(Seeded::new(2)));
    while client.is_handshaking() || server.is_handshaking() {
        server.receive(&client.take_output(), NOW).expect("server");
        client.receive(&server.take_output(), NOW).expect("client");
    }
    (client, server)
}

fn record_ops(ops: &mut Vec<Op>) {
    for (suite, label, evp) in [
        (CipherSuite::Aes128GcmSha256, "AES-128-GCM", "aes-128-gcm"),
        (CipherSuite::Aes256GcmSha384, "AES-256-GCM", "aes-256-gcm"),
        (
            CipherSuite::ChaCha20Poly1305Sha256,
            "ChaCha20-Poly1305",
            "chacha20-poly1305",
        ),
    ] {
        for size in [1024usize, 16384] {
            ops.push(op(
                format!("tls-record/{label}/send/{size}"),
                size,
                1,
                format!("speed -aead -evp {evp} -bytes {size} => F:0"),
                move || {
                    let (mut client, _server) = connected(suite);
                    let data = vec![0x61u8; size];
                    Box::new(move || {
                        client.send(black_box(&data)).expect("send");
                        black_box(client.take_output());
                    })
                },
            ));
            ops.push(op(
                format!("tls-record/{label}/receive/{size}"),
                size,
                1,
                format!("speed -aead -evp {evp} -bytes {size} -decrypt => F:0"),
                move || {
                    let (mut client, mut server) = connected(suite);
                    let data = vec![0x61u8; size];
                    let mut plain = vec![0u8; size];
                    Box::new(move || {
                        let record = bench_excluded(|| {
                            client.send(&data).expect("send");
                            client.take_output()
                        });
                        server.receive(black_box(&record), NOW).expect("receive");
                        let mut read = 0;
                        while read < size {
                            read += server.read(&mut plain[read..]);
                        }
                        black_box(&plain);
                    })
                },
            ));
        }
    }
}

pub fn ops(ops: &mut Vec<Op>) {
    handshake_ops(ops);
    record_ops(ops);
}

/// Accepts connections on loopback port `port` forever, one at a time,
/// completing a handshake on each and reading until the peer closes.
pub fn serve(config: &TlsConfig, port: u16) -> Result<(), String> {
    let server = Arc::new(config.server()?);
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|err| err.to_string())?;
    println!("ready");
    std::io::stdout().flush().map_err(|err| err.to_string())?;
    for tcp in listener.incoming().flatten() {
        let _ = tcp.set_nodelay(true);
        if let Ok(mut tls) = Stream::accept(Arc::clone(&server), tcp) {
            let mut buffer = [0u8; 1024];
            while matches!(tls.read(&mut buffer), Ok(read) if read > 0) {}
        }
    }
    Ok(())
}

/// Connects to loopback port `port` again and again for `budget`, each
/// time completing a handshake and closing; returns the handshakes done.
pub fn connect_loop(config: &TlsConfig, port: u16, budget: Duration) -> Result<u64, String> {
    let client = Arc::new(config.client()?);
    let start = Instant::now();
    let mut count = 0;
    while start.elapsed() < budget {
        let tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|err| err.to_string())?;
        let _ = tcp.set_nodelay(true);
        let mut tls = Stream::connect(Arc::clone(&client), tcp).map_err(|err| err.to_string())?;
        let _ = tls.close();
        count += 1;
    }
    Ok(count)
}
