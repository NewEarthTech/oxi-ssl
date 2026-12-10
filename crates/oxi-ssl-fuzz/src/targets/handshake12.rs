//! TLS 1.2 handshakes in both roles, through `Connection` alone, as
//! [`handshake`](super::handshake) drives TLS 1.3's.
//!
//! The first input byte sets the run as there: its high four bits plus one
//! give how many bytes each `receive` takes, bit 3 set gives both peers
//! plain certificates and clear extended ones, and its low three bits pick
//! what the connection under test reads. The second byte picks one of
//! [`SUITES`], which the client offers alone. The connection reads:
//!
//! 0. the rest as records, from its first flight on: the client's
//!    ClientHello and second flight for a server, the server's flights for
//!    a client;
//! 1. after a real first exchange, the rest as items where the peer's
//!    second flight belongs: the client's Certificate, ClientKeyExchange,
//!    CertificateVerify, ChangeCipherSpec, and Finished for a server, the
//!    server's NewSessionTicket, ChangeCipherSpec, and Finished for a
//!    client;
//! 2. after a whole real handshake, the rest as items sealed under the
//!    peer's keys: application data, alerts, and renegotiation;
//! 3. on a resumption with the ticket of a first handshake, the rest as
//!    items where the peer's resumed flight belongs: the client's
//!    ChangeCipherSpec and Finished for a server, the server's
//!    ServerHello, NewSessionTicket, ChangeCipherSpec, and Finished for a
//!    client;
//! 4. the same on a resumption by session ID, with a client that takes no
//!    ticket and a server that keeps its sessions, made for the run.
//!
//! The client asks for OCSP stapling and the server staples a response, so
//! a full handshake's seeds carry `status_request` and a CertificateStatus.
//!
//! An item is a kind, a 16-bit length, and that many bytes, and becomes
//! one record: kind 20 a change_cipher_spec, 21 an alert, 23 application
//! data, 0 a Finished whose verify_data the harness computes over the
//! handshake so far, and any other a handshake record. Records go in the
//! clear up to the first change_cipher_spec and sealed after it, under the
//! keys of the latest master secret a peer logged and the randoms of the
//! latest ClientHello and ServerHello: AES-GCM as RFC 5288 seals, AES-CCM
//! as RFC 6655, ChaCha20-Poly1305 as RFC 7905, and AES-CBC as RFC 5246
//! §6.2.3.2 or, with encrypt-then-MAC, RFC 7366. In mode 2 every record is
//! sealed, from sequence number 1. Both peers draw from fixed generators
//! and the server seals tickets under a fixed key, so every run repeats,
//! and a run that changes the ClientKeyExchange is sealed under the master
//! secret the server derives from it.

use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

use oxi_ssl_asn1::DateTime;
use oxi_ssl_hash::{Digest, Hmac, Sha1, Sha256, Sha384, tls1_prf};
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_pkey::ed25519;
use oxi_ssl_symm::{
    Aead, Aes, Aes128Ccm, Aes128Gcm, Aes256Ccm, Aes256Gcm, ChaCha20Poly1305, Padding, cbc_encrypt,
};
use oxi_ssl_tls::{
    CertificateVerifier, CertifiedKey, ClientAuth, ClientConfig, Connection, Error,
    ExtendedCertificate, ExternalPsk, KeyLog, ProtocolVersion, ServerConfig, SessionStore, Ticket,
    TicketKey, Tls12CipherSuite, Tls12Session, UnixTime,
};
use oxi_ssl_x509::{Algorithm, AttributeValue, Certificate, CertificateBuilder, Name, Validity};

use super::Outcome;
use super::keys::FixedRng;
use crate::rng::Rng;

/// The clock both peers see.
const NOW: UnixTime = UnixTime(1_796_400_000);

/// The hash of a suite's PRF, and of a CBC suite's MAC.
#[derive(Clone, Copy)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
}

/// A suite's record protection.
#[derive(Clone, Copy)]
enum Cipher {
    Gcm128,
    Gcm256,
    /// AES-128-CCM with a tag of this many bytes.
    Ccm128(usize),
    /// AES-256-CCM with a tag of this many bytes.
    Ccm256(usize),
    ChaCha,
    /// AES-CBC with a key of this many bytes and HMAC with this hash.
    Cbc(usize, Hash),
}

impl Cipher {
    /// The MAC key, key, and implicit IV lengths of RFC 5246 §6.3.
    fn lengths(self) -> (usize, usize, usize) {
        match self {
            Self::Gcm128 | Self::Ccm128(_) => (0, 16, 4),
            Self::Gcm256 | Self::Ccm256(_) => (0, 32, 4),
            Self::ChaCha => (0, 32, 12),
            Self::Cbc(key, Hash::Sha1) => (20, key, 0),
            Self::Cbc(key, Hash::Sha256) => (32, key, 0),
            Self::Cbc(key, Hash::Sha384) => (48, key, 0),
        }
    }
}

/// A suite the client offers alone, its PRF and record protection, and
/// whether the client offers encrypt-then-MAC.
pub(crate) struct Suite {
    suite: Tls12CipherSuite,
    prf: Hash,
    cipher: Cipher,
    encrypt_then_mac: bool,
}

/// One suite of each key exchange with each kind of record protection:
/// ECDHE with ECDSA and RSA keys, RSA, PSK, ECDHE_PSK, RSA_PSK, DHE_RSA,
/// and DHE_PSK; and AES-GCM, AES-CCM and its 8-byte tag,
/// ChaCha20-Poly1305, and AES-CBC with SHA-1, SHA-256, and SHA-384, with
/// and without encrypt-then-MAC.
pub(crate) const SUITES: [Suite; 12] = [
    Suite {
        suite: Tls12CipherSuite::EcdheEcdsaAes128GcmSha256,
        prf: Hash::Sha256,
        cipher: Cipher::Gcm128,
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::EcdheRsaAes256CbcSha384,
        prf: Hash::Sha384,
        cipher: Cipher::Cbc(32, Hash::Sha384),
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::EcdheRsaAes128CbcSha,
        prf: Hash::Sha256,
        cipher: Cipher::Cbc(16, Hash::Sha1),
        encrypt_then_mac: false,
    },
    Suite {
        suite: Tls12CipherSuite::RsaAes128Ccm,
        prf: Hash::Sha256,
        cipher: Cipher::Ccm128(16),
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::RsaAes256CbcSha256,
        prf: Hash::Sha256,
        cipher: Cipher::Cbc(32, Hash::Sha256),
        encrypt_then_mac: false,
    },
    Suite {
        suite: Tls12CipherSuite::PskAes128Ccm8,
        prf: Hash::Sha256,
        cipher: Cipher::Ccm128(8),
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::PskAes256CbcSha384,
        prf: Hash::Sha384,
        cipher: Cipher::Cbc(32, Hash::Sha384),
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::EcdhePskChaCha20Poly1305,
        prf: Hash::Sha256,
        cipher: Cipher::ChaCha,
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::RsaPskAes256GcmSha384,
        prf: Hash::Sha384,
        cipher: Cipher::Gcm256,
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::EcdheEcdsaAes256Ccm8,
        prf: Hash::Sha256,
        cipher: Cipher::Ccm256(8),
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::DheRsaAes128GcmSha256,
        prf: Hash::Sha256,
        cipher: Cipher::Gcm128,
        encrypt_then_mac: true,
    },
    Suite {
        suite: Tls12CipherSuite::DhePskAes256CbcSha384,
        prf: Hash::Sha384,
        cipher: Cipher::Cbc(32, Hash::Sha384),
        encrypt_then_mac: false,
    },
];

thread_local! {
    /// Secrets the peers logged in this thread's run, by label.
    static SECRETS: RefCell<Vec<(String, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    /// TLS 1.2 sessions the client kept in this thread's run.
    static SESSIONS: RefCell<Vec<Tls12Session>> = const { RefCell::new(Vec::new()) };
}

struct Secrets;

impl KeyLog for Secrets {
    fn log(&self, label: &str, _client_random: &[u8; 32], secret: &[u8]) {
        SECRETS.with_borrow_mut(|secrets| secrets.push((label.into(), secret.to_vec())));
    }
}

/// A session store that lives as long as one run.
struct Sessions;

impl SessionStore for Sessions {
    fn put(&self, _server_name: Option<&str>, _ticket: Ticket) {}

    fn take(&self, _server_name: Option<&str>) -> Option<Ticket> {
        None
    }

    fn put_tls12(&self, _server_name: Option<&str>, session: Tls12Session) {
        SESSIONS.with_borrow_mut(|sessions| sessions.push(session));
    }

    fn take_tls12(&self, _server_name: Option<&str>) -> Option<Tls12Session> {
        SESSIONS.with_borrow_mut(Vec::pop)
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

/// The 4.1.1 oracle's P-256 and RSA-2048 keys, which the conformance
/// vectors hold: making an RSA key in each child would take seconds.
const P256_KEY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../oxi-ssl-conformance/vectors/oracle/4.1.1/keys/P-256/priv.der"
));
const RSA_KEY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../oxi-ssl-conformance/vectors/oracle/4.1.1/keys/RSA-2048/priv.der"
));

struct Peers {
    /// For each suite, a client that takes tickets and one that does not.
    clients: Vec<(Arc<ClientConfig>, Arc<ClientConfig>)>,
    /// A server of every suite that keeps no sessions.
    server: Arc<ServerConfig>,
    /// The server's certificates and the DER of their keys, which are not
    /// `Clone`, for a server made for one run.
    identities: Vec<(Certificate, &'static [u8])>,
    /// Whether both sides' certificates are plain, or extended ones.
    plain: bool,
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

/// A certificate for `key`, signed by a fixed Ed25519 key: the peers take
/// any certificate, so only the key in it matters.
fn certificate(key: &PrivateKey, serial: u64) -> Option<Certificate> {
    let signer = PrivateKey::from(ed25519::SigningKey::from_seed(&[9; 32]));
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).ok()?,
        DateTime::new(2036, 1, 1, 0, 0, 0).ok()?,
    );
    let name = Name::from_attributes([(
        oxi_ssl_x509::name::attribute::COMMON_NAME,
        AttributeValue::Utf8(format!("fuzz {serial}")),
    )]);
    CertificateBuilder::new(
        serial.into(),
        name.clone(),
        validity,
        name,
        &key.public_key(),
    )
    .sign_deterministic(&signer, Algorithm::for_key(signer.algorithm(), None)?)
    .ok()
}

fn psk() -> Option<ExternalPsk> {
    ExternalPsk::new(b"Client_identity", &[0x5c; 16]).ok()
}

/// A server of `identities`, keeping `sessions` in its cache, serving them
/// as extended certificates unless `plain`.
fn server_config(
    identities: &[(Certificate, &[u8])],
    sessions: usize,
    plain: bool,
) -> Option<Arc<ServerConfig>> {
    let certified = || {
        identities
            .iter()
            .map(|(certificate, key)| {
                CertifiedKey::new(vec![certificate.clone()], PrivateKey::from_der(key).ok()?).ok()
            })
            .collect::<Option<Vec<_>>>()
    };
    let verifier: Arc<dyn CertificateVerifier> = Arc::new(AcceptAll);
    let authorities: Vec<Certificate> = identities.iter().map(|(c, _)| c.clone()).collect();
    let mut server = ServerConfig::builder(certified()?);
    if !plain {
        // The same certificates again as extended ones, which replace the
        // default set, so the fuzzed ClientHellos reach the checks.
        let extended = certified()?
            .into_iter()
            .map(|certified| ExtendedCertificate::new(certified, Vec::new()))
            .collect();
        server = server.extended_certificates(extended, Arc::new(super::handshake::AnyCheck));
    }
    server
        .protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
        .tls12_cipher_suites(Tls12CipherSuite::ALL)
        .server_preference(true)
        .prioritize_chacha(true)
        .strict(true)
        .certificate_authorities(&authorities)
        .psk(psk()?)
        .client_auth(ClientAuth::Optional(verifier))
        .ticket_key(TicketKey::new([7; 16], &[9; 32]))
        .session_cache_size(sessions)
        .ocsp_stapler(Arc::new(super::handshake::Staple))
        .key_log(Arc::new(Secrets))
        .build()
        .ok()
        .map(Arc::new)
}

fn build(plain: bool) -> Option<Peers> {
    let identities = vec![
        (
            certificate(&PrivateKey::from_der(P256_KEY).ok()?, 1)?,
            P256_KEY,
        ),
        (
            certificate(&PrivateKey::from_der(RSA_KEY).ok()?, 2)?,
            RSA_KEY,
        ),
    ];
    let client_key = || PrivateKey::from(ed25519::SigningKey::from_seed(&[2; 32]));
    let client_certificate = certificate(&client_key(), 3)?;
    let verifier: Arc<dyn CertificateVerifier> = Arc::new(AcceptAll);
    let mut clients = Vec::new();
    for suite in &SUITES {
        let client = |tickets: bool| {
            let certified =
                CertifiedKey::new(vec![client_certificate.clone()], client_key()).ok()?;
            let builder = ClientConfig::builder(Arc::clone(&verifier));
            let builder = if plain {
                builder.client_certificate(certified)
            } else {
                builder.extended_client_certificates(
                    vec![ExtendedCertificate::new(certified, Vec::new())],
                    Arc::new(super::handshake::AnyCheck),
                )
            };
            builder
                .protocol_versions(&[ProtocolVersion::Tls12])
                .tls12_cipher_suites(&[suite.suite])
                .encrypt_then_mac(suite.encrypt_then_mac)
                .psk(psk()?)
                .server_name("localhost")
                .session_store(Arc::new(Sessions))
                .tls12_session_tickets(tickets)
                .status_request(true)
                .max_fragment_length(4096)
                .key_log(Arc::new(Secrets))
                .build()
                .ok()
                .map(Arc::new)
        };
        clients.push((client(true)?, client(false)?));
    }
    Some(Peers {
        clients,
        server: server_config(&identities, 0, plain)?,
        identities,
        plain,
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
}

/// Reads whatever `peer` has for its user and takes what it would send.
fn drain(peer: &mut Connection) {
    let mut buffer = [0u8; 4096];
    while peer.read(&mut buffer) > 0 {}
    let _ = (peer.take_output(), peer.is_connected(), peer.error());
}

/// One record of `content_type` holding `fragment`.
fn record(content_type: u8, fragment: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(fragment.len()).ok()?;
    let mut out = vec![content_type, 3, 3];
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(fragment);
    Some(out)
}

/// The records of a flight, each its content type and fragment.
fn records(flight: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut rest = flight;
    while let Some((header, after)) = rest.split_first_chunk::<5>() {
        let Some((fragment, after)) =
            after.split_at_checked(usize::from(u16::from_be_bytes([header[3], header[4]])))
        else {
            break;
        };
        out.push((header[0], fragment));
        rest = after;
    }
    out
}

/// The handshake messages a flight sends in the clear: its handshake
/// records up to its change_cipher_spec.
fn clear_handshake(flight: &[u8]) -> Vec<u8> {
    records(flight)
        .into_iter()
        .take_while(|(content_type, _)| *content_type != 20)
        .filter(|(content_type, _)| *content_type == 22)
        .flat_map(|(_, fragment)| fragment.iter().copied())
        .collect()
}

/// The random of the last handshake message of `kind`, a ClientHello or
/// a ServerHello, in a stream of handshake messages.
fn hello_random(transcript: &[u8], kind: u8) -> Option<[u8; 32]> {
    let mut found = None;
    let mut rest = transcript;
    while let Some((header, after)) = rest.split_first_chunk::<4>() {
        let len =
            usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
        let Some((body, after)) = after.split_at_checked(len) else {
            break;
        };
        if header[0] == kind
            && let Some(random) = body.get(2..34)
        {
            found = <[u8; 32]>::try_from(random).ok();
        }
        rest = after;
    }
    found
}

/// The TLS 1.2 PRF of RFC 5246 §5 with the suite's hash.
fn prf(hash: Hash, secret: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) -> Option<()> {
    let joined = [label, seed].concat();
    match hash {
        Hash::Sha384 => tls1_prf::derive::<Sha384>(secret, &joined, out),
        _ => tls1_prf::derive::<Sha256>(secret, &joined, out),
    }
    .ok()
}

fn hmac<D: Digest>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = Hmac::<D>::default();
    mac.set_key(key);
    for part in parts {
        mac.update(part);
    }
    let mut tag = D::ZEROED_OUTPUT;
    mac.finalize_into(&mut tag);
    tag.as_ref().to_vec()
}

/// A Finished message from the side `label` names, over `transcript`
/// (RFC 5246 §7.4.9).
fn finished(suite: &Suite, master: &[u8], label: &[u8], transcript: &[u8]) -> Option<Vec<u8>> {
    let hash = match suite.prf {
        Hash::Sha384 => Sha384::digest(transcript).as_ref().to_vec(),
        _ => Sha256::digest(transcript).as_ref().to_vec(),
    };
    let mut message = vec![20, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    prf(suite.prf, master, label, &hash, &mut message[4..])?;
    Some(message)
}

/// One direction's record keys, cut from the key block (RFC 5246 §6.3),
/// and its next sequence number.
struct Sealer12 {
    suite: &'static Suite,
    mac_key: Vec<u8>,
    key: Vec<u8>,
    iv: Vec<u8>,
    sequence: u64,
}

impl Sealer12 {
    /// The keys the client (`client_writes`) or the server writes with,
    /// from `master` and the randoms of `transcript`'s hellos.
    fn new(
        suite: &'static Suite,
        master: &[u8],
        transcript: &[u8],
        client_writes: bool,
        sequence: u64,
    ) -> Option<Self> {
        let client_random = hello_random(transcript, 1)?;
        let server_random = hello_random(transcript, 2)?;
        let (mac, key, iv) = suite.cipher.lengths();
        let mut block = vec![0; 2 * (mac + key + iv)];
        prf(
            suite.prf,
            master,
            b"key expansion",
            &[server_random, client_random].concat(),
            &mut block,
        )?;
        let pick = |at: usize, len: usize| {
            let start = at + if client_writes { 0 } else { len };
            block[start..start + len].to_vec()
        };
        Some(Self {
            suite,
            mac_key: pick(0, mac),
            key: pick(2 * mac, key),
            iv: pick(2 * (mac + key), iv),
            sequence,
        })
    }

    /// A record of `content_type` holding `content`, sealed.
    fn seal(&mut self, content_type: u8, content: &[u8]) -> Option<Vec<u8>> {
        let sequence = self.sequence.to_be_bytes();
        let header = |len: usize| -> Option<Vec<u8>> {
            let len = u16::try_from(len).ok()?.to_be_bytes();
            Some([&sequence[..], &[content_type, 3, 3], &len].concat())
        };
        let fragment = match self.suite.cipher {
            Cipher::ChaCha => {
                let mut nonce: [u8; 12] = self.iv.as_slice().try_into().ok()?;
                for (byte, counter) in nonce[4..].iter_mut().zip(sequence) {
                    *byte ^= counter;
                }
                let mut body = content.to_vec();
                let key = self.key.as_slice().try_into().ok()?;
                let tag = ChaCha20Poly1305::new(key)
                    .seal_in_place_detached(&nonce, &header(content.len())?, &mut body)
                    .ok()?;
                [body.as_slice(), tag.as_bytes()].concat()
            }
            Cipher::Cbc(_, mac) => self.seal_cbc(mac, &header, content)?,
            cipher => {
                let nonce = [self.iv.as_slice(), &sequence].concat();
                let aad = header(content.len())?;
                let mut body = content.to_vec();
                let mut tag = vec![0; 16];
                match cipher {
                    Cipher::Gcm128 => {
                        let aead = Aes128Gcm::new(self.key.as_slice().try_into().ok()?);
                        tag = aead
                            .seal_in_place_detached(&nonce, &aad, &mut body)
                            .ok()?
                            .as_bytes()
                            .to_vec();
                    }
                    Cipher::Gcm256 => {
                        let aead = Aes256Gcm::new(self.key.as_slice().try_into().ok()?);
                        tag = aead
                            .seal_in_place_detached(&nonce, &aad, &mut body)
                            .ok()?
                            .as_bytes()
                            .to_vec();
                    }
                    Cipher::Ccm128(len) => {
                        tag.truncate(len);
                        Aes128Ccm::new(self.key.as_slice().try_into().ok()?)
                            .encrypt_in_place_detached(&nonce, &aad, &mut body, &mut tag)
                            .ok()?;
                    }
                    Cipher::Ccm256(len) => {
                        tag.truncate(len);
                        Aes256Ccm::new(self.key.as_slice().try_into().ok()?)
                            .encrypt_in_place_detached(&nonce, &aad, &mut body, &mut tag)
                            .ok()?;
                    }
                    _ => return None,
                }
                [&sequence[..], &body, &tag].concat()
            }
        };
        self.sequence += 1;
        record(content_type, &fragment)
    }

    /// An AES-CBC fragment: the IV, then the content, its MAC, and padding
    /// encrypted, or with encrypt-then-MAC the content and padding
    /// encrypted and the MAC after.
    fn seal_cbc(
        &self,
        mac: Hash,
        header: &dyn Fn(usize) -> Option<Vec<u8>>,
        content: &[u8],
    ) -> Option<Vec<u8>> {
        let tag = |parts: &[&[u8]]| match mac {
            Hash::Sha1 => hmac::<Sha1>(&self.mac_key, parts),
            Hash::Sha256 => hmac::<Sha256>(&self.mac_key, parts),
            Hash::Sha384 => hmac::<Sha384>(&self.mac_key, parts),
        };
        let cipher = Aes::new(&self.key).ok()?;
        let iv = [0x5a; 16];
        let mut plaintext = content.to_vec();
        if !self.suite.encrypt_then_mac {
            plaintext.extend(tag(&[&header(content.len())?, content]));
        }
        let padding = 15 - plaintext.len() % 16;
        plaintext.extend(std::iter::repeat_n(padding as u8, padding + 1));
        let encrypted = cbc_encrypt(&cipher, &iv, &plaintext, Padding::None).ok()?;
        let mut fragment = [&iv[..], &encrypted].concat();
        if self.suite.encrypt_then_mac {
            let mac = tag(&[&header(fragment.len())?, &fragment]);
            fragment.extend(mac);
        }
        Some(fragment)
    }
}

/// The items of `body`: each a kind and its bytes.
fn items(body: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some((&kind, after)) = rest.split_first()
        && let Some((len, after)) = after.split_first_chunk::<2>()
        && let Some((content, after)) =
            after.split_at_checked(usize::from(u16::from_be_bytes(*len)))
    {
        out.push((kind, content));
        rest = after;
    }
    out
}

/// Where a run of items goes, and what it knows of the handshake so far.
struct Delivery<'a> {
    peer: &'a mut Connection,
    suite: &'static Suite,
    /// The handshake messages so far, which a Finished covers.
    transcript: Vec<u8>,
    /// Whether the items come from the client.
    from_client: bool,
    chunk: usize,
}

impl Delivery<'_> {
    /// Feeds `body`'s items to the peer, each as one record: in the clear
    /// until a change_cipher_spec, and after it sealed; from the first
    /// item when `sealer` is given.
    fn deliver(mut self, body: &[u8], mut sealer: Option<Sealer12>) {
        let label: &[u8] = if self.from_client {
            b"client finished"
        } else {
            b"server finished"
        };
        let mut pending = Vec::new();
        for (kind, content) in items(body) {
            let (content_type, message) = match kind {
                0 => {
                    let Some(message) = secret("CLIENT_RANDOM")
                        .and_then(|master| finished(self.suite, &master, label, &self.transcript))
                    else {
                        continue;
                    };
                    (22, message)
                }
                20 | 21 | 23 => (kind, content.to_vec()),
                _ => (22, content.to_vec()),
            };
            let sealed = match sealer.as_mut() {
                Some(sealer) => sealer.seal(content_type, &message),
                None => record(content_type, &message),
            };
            pending.extend(sealed.unwrap_or_default());
            if content_type == 22 {
                self.transcript.extend_from_slice(&message);
            }
            if content_type == 20 && sealer.is_none() {
                feed(self.peer, &pending, self.chunk);
                pending.clear();
                sealer = secret("CLIENT_RANDOM").and_then(|master| {
                    Sealer12::new(self.suite, &master, &self.transcript, self.from_client, 0)
                });
            }
        }
        feed(self.peer, &pending, self.chunk);
        drain(self.peer);
    }
}

/// A full handshake's flights, delivered as far as asked.
struct Exchange {
    client: Connection,
    server: Connection,
    hello: Vec<u8>,
    reply: Vec<u8>,
    second: Vec<u8>,
    last: Vec<u8>,
}

/// A fresh handshake of the client offering `SUITES[suite]` with
/// `server`, with this thread's secrets and sessions cleared, carried
/// through `steps` flights: 1 the ClientHello, 2 the server's reply, 3
/// the client's second flight, 4 the server's last.
fn exchange(
    peers: &Peers,
    suite: usize,
    tickets: bool,
    server: &Arc<ServerConfig>,
    steps: usize,
) -> Option<Exchange> {
    SECRETS.with_borrow_mut(Vec::clear);
    SESSIONS.with_borrow_mut(Vec::clear);
    let (with, without) = peers.clients.get(suite)?;
    let config = if tickets { with } else { without };
    let mut client = Connection::client(Arc::clone(config), rng(2), NOW).ok()?;
    let mut server = Connection::server(Arc::clone(server), rng(1));
    let hello = client.take_output();
    let (mut reply, mut second, mut last) = (Vec::new(), Vec::new(), Vec::new());
    if steps >= 2 {
        server.receive(&hello, NOW).ok()?;
        reply = server.take_output();
    }
    if steps >= 3 {
        client.receive(&reply, NOW).ok()?;
        second = client.take_output();
    }
    if steps >= 4 {
        server.receive(&second, NOW).ok()?;
        last = server.take_output();
        client.receive(&last, NOW).ok()?;
    }
    Some(Exchange {
        client,
        server,
        hello,
        reply,
        second,
        last,
    })
}

/// A resumption: a whole first handshake that leaves the client a ticket
/// or, with `tickets` off, a session ID with a server made to keep it;
/// then a second client that offers it, its ClientHello taken but not
/// delivered.
struct Resumption {
    client: Connection,
    server: Connection,
    hello: Vec<u8>,
}

fn resumption(peers: &Peers, suite: usize, tickets: bool) -> Option<Resumption> {
    let server = if tickets {
        Arc::clone(&peers.server)
    } else {
        server_config(&peers.identities, 4, peers.plain)?
    };
    exchange(peers, suite, tickets, &server, 4)?;
    let (with, without) = peers.clients.get(suite)?;
    let config = if tickets { with } else { without };
    let mut client = Connection::client(Arc::clone(config), rng(3), NOW).ok()?;
    Some(Resumption {
        hello: client.take_output(),
        client,
        server: Connection::server(server, rng(4)),
    })
}

/// The first byte's bytes per `receive`, whether the peers' certificates
/// are plain, and mode, the second byte's suite, and the rest.
fn split_control(input: &[u8]) -> Option<(usize, bool, u8, usize, &[u8])> {
    let (&control, rest) = input.split_first()?;
    let (&suite, rest) = rest.split_first()?;
    Some((
        usize::from(control >> 4) + 1,
        control & 8 != 0,
        control & 7,
        usize::from(suite) % SUITES.len(),
        rest,
    ))
}

/// Feeds a server client flights: its ClientHello and second flight as
/// records, the second flight as items, sealed post-handshake items, or
/// the client's flight on a resumption.
pub(crate) fn server_role(input: &[u8]) -> Outcome {
    match server_run(input) {
        Some(_) => Outcome::Accepted,
        None => Outcome::Rejected,
    }
}

/// [`server_role`]'s run, which gives the server it fed.
fn server_run(input: &[u8]) -> Option<Connection> {
    let (chunk, plain, mode, index, body) = split_control(input)?;
    let peers = peers(plain)?;
    let suite = &SUITES[index];
    let (mut server, transcript, sealer) = match mode {
        1 | 2 => {
            let mut run = exchange(peers, index, true, &peers.server, 3)?;
            let hellos = [clear_handshake(&run.hello), clear_handshake(&run.reply)].concat();
            if mode == 1 {
                (run.server, hellos, None)
            } else {
                run.server.receive(&run.second, NOW).ok()?;
                let master = secret("CLIENT_RANDOM")?;
                let sealer = Sealer12::new(suite, &master, &hellos, true, 1);
                (run.server, Vec::new(), sealer)
            }
        }
        3 | 4 => {
            let Resumption {
                mut server, hello, ..
            } = resumption(peers, index, mode == 3)?;
            server.receive(&hello, NOW).ok()?;
            let reply = server.take_output();
            let mut transcript = [clear_handshake(&hello), clear_handshake(&reply)].concat();
            let master = secret("CLIENT_RANDOM")?;
            let server_finished = finished(suite, &master, b"server finished", &transcript)?;
            transcript.extend(server_finished);
            (server, transcript, None)
        }
        _ => {
            let mut server = Connection::server(Arc::clone(&peers.server), rng(1));
            feed(&mut server, body, chunk);
            drain(&mut server);
            return Some(server);
        }
    };
    Delivery {
        peer: &mut server,
        suite,
        transcript,
        from_client: true,
        chunk,
    }
    .deliver(body, sealer);
    Some(server)
}

/// Feeds a client server flights: its whole reply as records, its last
/// flight as items, sealed post-handshake items, or its resumed flight.
pub(crate) fn client_role(input: &[u8]) -> Outcome {
    match client_run(input) {
        Some(_) => Outcome::Accepted,
        None => Outcome::Rejected,
    }
}

/// [`client_role`]'s run, which gives the client it fed.
fn client_run(input: &[u8]) -> Option<Connection> {
    let (chunk, plain, mode, index, body) = split_control(input)?;
    let peers = peers(plain)?;
    let suite = &SUITES[index];
    let (mut client, transcript, sealer) = match mode {
        1 | 2 => {
            let steps = if mode == 1 { 3 } else { 4 };
            let run = exchange(peers, index, true, &peers.server, steps)?;
            let hellos = [clear_handshake(&run.hello), clear_handshake(&run.reply)].concat();
            let master = secret("CLIENT_RANDOM")?;
            if mode == 1 {
                let mut transcript = [hellos, clear_handshake(&run.second)].concat();
                let client_finished = finished(suite, &master, b"client finished", &transcript)?;
                transcript.extend(client_finished);
                (run.client, transcript, None)
            } else {
                let sealer = Sealer12::new(suite, &master, &hellos, false, 1);
                (run.client, Vec::new(), sealer)
            }
        }
        3 | 4 => {
            let Resumption { client, hello, .. } = resumption(peers, index, mode == 3)?;
            (client, clear_handshake(&hello), None)
        }
        _ => {
            let mut run = exchange(peers, index, true, &peers.server, 1)?;
            feed(&mut run.client, body, chunk);
            drain(&mut run.client);
            return Some(run.client);
        }
    };
    Delivery {
        peer: &mut client,
        suite,
        transcript,
        from_client: false,
        chunk,
    }
    .deliver(body, sealer);
    Some(client)
}

/// The records of `flight` as items, its change_cipher_spec as one, and
/// each sealed record after it as a Finished the harness computes.
fn as_items(flight: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut sealed = false;
    for (content_type, fragment) in records(flight) {
        let (kind, content): (u8, &[u8]) = if sealed {
            (0, &[])
        } else {
            (content_type, fragment)
        };
        sealed |= content_type == 20;
        out.push(kind);
        out.extend_from_slice(&u16::try_from(content.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(content);
    }
    out
}

/// A seed of extended certificates; [`seeds`] adds each again with plain
/// ones.
fn seed(mode: u8, chunk_bits: u8, suite: usize, body: &[u8]) -> Vec<u8> {
    let mut seed = vec![chunk_bits << 4 | mode, suite as u8];
    seed.extend_from_slice(body);
    seed
}

/// Application data, then close_notify, for either side to send.
const DATA_AND_CLOSE: &[u8] = &[23, 0, 3, b'a', b'b', b'c', 21, 0, 2, 1, 0];

/// A server's HelloRequest, which a client refuses or ignores.
const HELLO_REQUEST: &[u8] = &[22, 0, 4, 0, 0, 0, 0];

/// Seeds from real handshakes of every suite: the flights as records, the
/// second or last flight as items, the items that follow a handshake, a
/// ClientHello again as renegotiation, and the resumed flights; each for
/// the peers of extended certificates and again for those of plain ones,
/// whose flights are the same.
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
    let mut seeds = Vec::new();
    for index in 0..SUITES.len() {
        let Some(run) = exchange(peers, index, true, &peers.server, 4) else {
            continue;
        };
        if role_is_server {
            let mut renegotiation = vec![22];
            let hello = clear_handshake(&run.hello);
            renegotiation.extend_from_slice(&u16::try_from(hello.len()).unwrap_or(0).to_be_bytes());
            renegotiation.extend_from_slice(&hello);
            seeds.push(seed(
                0,
                15,
                index,
                &[run.hello.as_slice(), &run.second].concat(),
            ));
            seeds.push(seed(1, 15, index, &as_items(&run.second)));
            seeds.push(seed(
                2,
                15,
                index,
                &[&renegotiation, DATA_AND_CLOSE].concat(),
            ));
        } else {
            seeds.push(seed(
                0,
                15,
                index,
                &[run.reply.as_slice(), &run.last].concat(),
            ));
            seeds.push(seed(1, 15, index, &as_items(&run.last)));
            seeds.push(seed(
                2,
                15,
                index,
                &[HELLO_REQUEST, DATA_AND_CLOSE].concat(),
            ));
        }
        for (mode, tickets) in [(3, true), (4, false)] {
            let Some(Resumption {
                mut server, hello, ..
            }) = resumption(peers, index, tickets)
            else {
                continue;
            };
            if server.receive(&hello, NOW).is_err() {
                continue;
            }
            let reply = server.take_output();
            seeds.push(if role_is_server {
                seed(
                    mode,
                    15,
                    index,
                    &[&[20, 0, 1, 1, 0, 0, 0][..], DATA_AND_CLOSE].concat(),
                )
            } else {
                seed(mode, 15, index, &as_items(&reply))
            });
        }
    }
    if let Some(first) = seeds.first().cloned() {
        seeds.push([&[1 << 4][..], &first[1..]].concat());
    }
    seeds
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
        Delivery, NOW, SUITES, as_items, clear_handshake, client_run, client_seeds, exchange,
        finished, peers, resumption, secret, server_run, server_seeds,
    };

    /// Every seed of modes 0, 1, 3, and 4 completes its handshake, a
    /// resumption in modes 3 and 4; in mode 2 the peer reads the data and
    /// the close_notify after a ClientHello or HelloRequest.
    #[test]
    fn every_seed_completes_its_handshake() {
        for (seeds, run) in [
            (
                server_seeds(),
                server_run as fn(&[u8]) -> Option<super::Connection>,
            ),
            (client_seeds(), client_run),
        ] {
            assert!(seeds.len() >= 5 * SUITES.len(), "{} seeds", seeds.len());
            for seed in seeds {
                let mode = seed[0] & 7;
                let suite = SUITES[usize::from(seed[1])].suite;
                let peer = run(&seed).expect("runs");
                if mode == 2 {
                    assert!(peer.peer_closed(), "{suite:?} mode 2: {:?}", peer.error());
                } else {
                    assert!(
                        peer.is_connected(),
                        "{suite:?} mode {mode}: {:?}",
                        peer.error()
                    );
                    assert_eq!(peer.is_resumed(), mode >= 3, "{suite:?} mode {mode}");
                }
            }
        }
    }

    #[test]
    fn a_client_flight_resealed_from_items_completes_every_server_handshake() {
        let peers = peers(false).expect("peers");
        for (index, suite) in SUITES.iter().enumerate() {
            let mut run = exchange(peers, index, true, &peers.server, 3).expect("exchange");
            let transcript = [clear_handshake(&run.hello), clear_handshake(&run.reply)].concat();
            Delivery {
                peer: &mut run.server,
                suite,
                transcript,
                from_client: true,
                chunk: 1 << 16,
            }
            .deliver(&as_items(&run.second), None);
            assert!(
                run.server.is_connected(),
                "{:?}: {:?}",
                suite.suite,
                run.server.error()
            );
        }
    }

    #[test]
    fn a_server_flight_resealed_from_items_completes_every_client_handshake() {
        let peers = peers(false).expect("peers");
        for (index, suite) in SUITES.iter().enumerate() {
            let mut run = exchange(peers, index, true, &peers.server, 3).expect("exchange");
            let mut server = run.server;
            server
                .receive(&run.second, NOW)
                .expect("server reads the flight");
            let last = server.take_output();
            let mut transcript = [
                clear_handshake(&run.hello),
                clear_handshake(&run.reply),
                clear_handshake(&run.second),
            ]
            .concat();
            let master = secret("CLIENT_RANDOM").expect("master");
            transcript.extend(
                finished(suite, &master, b"client finished", &transcript).expect("finished"),
            );
            Delivery {
                peer: &mut run.client,
                suite,
                transcript,
                from_client: false,
                chunk: 1 << 16,
            }
            .deliver(&as_items(&last), None);
            assert!(
                run.client.is_connected(),
                "{:?}: {:?}",
                suite.suite,
                run.client.error()
            );
        }
    }

    #[test]
    fn sealed_application_data_reaches_both_peers_of_every_suite() {
        let peers = peers(false).expect("peers");
        for (index, suite) in SUITES.iter().enumerate() {
            for client_writes in [true, false] {
                let mut run = exchange(peers, index, true, &peers.server, 4).expect("exchange");
                let hellos = [clear_handshake(&run.hello), clear_handshake(&run.reply)].concat();
                let master = secret("CLIENT_RANDOM").expect("master");
                let mut sealer =
                    super::Sealer12::new(suite, &master, &hellos, client_writes, 1).expect("keys");
                let record = sealer.seal(23, b"abc").expect("sealed");
                let peer = if client_writes {
                    &mut run.server
                } else {
                    &mut run.client
                };
                peer.receive(&record, NOW).expect("reads the record");
                let mut buffer = [0u8; 8];
                assert_eq!(peer.read(&mut buffer), 3, "{:?}", suite.suite);
                assert_eq!(&buffer[..3], b"abc");
            }
        }
    }

    #[test]
    fn a_resumed_server_flight_from_items_resumes_every_client() {
        let peers = peers(false).expect("peers");
        for (index, suite) in SUITES.iter().enumerate() {
            for tickets in [true, false] {
                let mut resumed = resumption(peers, index, tickets).expect("resumption");
                resumed
                    .server
                    .receive(&resumed.hello, NOW)
                    .expect("server reads the hello");
                let reply = resumed.server.take_output();
                Delivery {
                    peer: &mut resumed.client,
                    suite,
                    transcript: clear_handshake(&resumed.hello),
                    from_client: false,
                    chunk: 1 << 16,
                }
                .deliver(&as_items(&reply), None);
                assert!(
                    resumed.client.is_connected() && resumed.client.is_resumed(),
                    "{:?} tickets {tickets}: {:?}",
                    suite.suite,
                    resumed.client.error()
                );
            }
        }
    }
}
