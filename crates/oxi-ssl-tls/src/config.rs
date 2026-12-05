//! What a client or a server is set up with: versions, cipher suites,
//! groups, signature schemes, ALPN, the server name, certificates, and the
//! verifier that checks the peer's.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_x509::{
    Certificate, Purpose, ReferenceIdentity, TrustStore, VerifyErrorKind, VerifyOptions,
    date_time_from_unix,
};

use crate::{CipherSuite, Error, NamedGroup, SignatureScheme};

/// A point in time: seconds since the Unix epoch, as the caller's clock
/// gives them. The protocol core never reads a clock (ADR 0009); the
/// caller passes the time in, and the verifier receives it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(pub u64);

/// A certificate chain, end-entity certificate first, and the private key
/// of that certificate.
pub struct CertifiedKey {
    chain: Vec<Certificate>,
    key: PrivateKey,
    schemes: Vec<SignatureScheme>,
}

impl CertifiedKey {
    /// Pairs `chain` with `key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty chain or a key that is not the
    /// end-entity certificate's, and [`Error::UnsupportedKey`] for a key no
    /// supported signature scheme signs with, such as an ML-KEM key, or an
    /// end-entity certificate whose key oxi-ssl cannot read.
    pub fn new(chain: Vec<Certificate>, key: PrivateKey) -> Result<Self, Error> {
        let end_entity = chain.first().ok_or(Error::InvalidConfig)?;
        let certified = end_entity.public_key().map_err(|_| Error::UnsupportedKey)?;
        if certified != key.public_key() {
            return Err(Error::InvalidConfig);
        }
        let schemes: Vec<SignatureScheme> = SignatureScheme::ALL
            .iter()
            .copied()
            .filter(|scheme| scheme.is_supported() && scheme.fits_private(&key))
            .collect();
        if schemes.is_empty() {
            return Err(Error::UnsupportedKey);
        }
        Ok(Self {
            chain,
            key,
            schemes,
        })
    }

    /// The chain, end-entity certificate first.
    pub fn chain(&self) -> &[Certificate] {
        &self.chain
    }

    /// The signature schemes the key signs CertificateVerify with: one for
    /// most keys, and one per digest for an RSA key.
    pub fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }

    /// The first scheme in `preference` the key signs with that `offered`
    /// holds.
    pub(crate) fn choose_scheme(
        &self,
        preference: &[SignatureScheme],
        offered: impl Fn(SignatureScheme) -> bool,
    ) -> Option<SignatureScheme> {
        preference
            .iter()
            .copied()
            .find(|scheme| self.schemes.contains(scheme) && offered(*scheme))
    }

    pub(crate) fn key(&self) -> &PrivateKey {
        &self.key
    }
}

impl fmt::Debug for CertifiedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertifiedKey")
            .field("chain", &self.chain.len())
            .field("schemes", &self.schemes)
            .finish_non_exhaustive()
    }
}

/// Checks the certificate chain a peer sent.
///
/// A client calls it with the server name it asked for; a server, checking
/// a client, with `None`. The time is the caller's, as
/// [`Connection::receive`](crate::Connection::receive) was given it.
pub trait CertificateVerifier: Send + Sync {
    /// Checks `end_entity` and the `intermediates` that followed it, in
    /// the order the peer sent them.
    ///
    /// # Errors
    ///
    /// The error the handshake ends with: [`Error::BadCertificate`],
    /// [`Error::UnknownCa`], or [`Error::UnsupportedCertificate`] for the
    /// alerts of the same names.
    fn verify(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        server_name: Option<&str>,
        now: UnixTime,
    ) -> Result<(), Error>;
}

/// Checks a peer's certificate chain with RFC 5280 path validation
/// ([`oxi_ssl_x509::verify`]) up to a trust anchor in a [`TrustStore`], as
/// OpenSSL does in TLS: the validity dates at the caller's time, the
/// purpose (`sslserver` for a server's chain, `sslclient` for a client's),
/// the name the client connects to as a DNS or IP reference identity
/// (RFC 9525), and security level 2 for key sizes and digests, both
/// oracles' default in TLS.
#[derive(Clone, Debug)]
pub struct PathVerifier {
    store: TrustStore,
    peer: Peer,
    security_level: Option<u8>,
}

/// Whose chain a [`PathVerifier`] checks, which sets the purpose and the
/// identity the chain must present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Peer {
    /// A server's, which must present the name the client connects to.
    Server,
    /// A server's, which may present any name.
    AnyServer,
    /// A client's: TLS gives a server no name to hold a client to.
    Client,
}

impl Peer {
    fn purpose(self) -> Purpose {
        match self {
            Self::Server | Self::AnyServer => Purpose::SslServer,
            Self::Client => Purpose::SslClient,
        }
    }
}

impl PathVerifier {
    /// A verifier of servers' chains, for a client: purpose `sslserver`,
    /// and the client's server name as the identity the end-entity
    /// certificate must present.
    ///
    /// A client whose configuration names no server
    /// ([`ClientConfigBuilder::server_name`]) is refused every server, with
    /// `bad_certificate`: without a name there is no identity to check.
    pub fn for_servers(store: TrustStore) -> Self {
        Self::new(store, Peer::Server)
    }

    /// A verifier of servers' chains that checks no identity: it passes
    /// any server whose chain reaches a trust anchor for the purpose
    /// `sslserver`, whatever names its certificate holds, and whatever
    /// server name the client set.
    ///
    /// This gives up server authentication by name: anyone who holds a
    /// certificate for any name from an authority in `store` can stand in
    /// for the server. Use it only when `store` itself ties the connection
    /// to one server, such as a private authority that issues to that
    /// server alone; otherwise use [`PathVerifier::for_servers`].
    pub fn for_servers_without_identity_check(store: TrustStore) -> Self {
        Self::new(store, Peer::AnyServer)
    }

    /// A verifier of clients' chains, for a server: purpose `sslclient`.
    pub fn for_clients(store: TrustStore) -> Self {
        Self::new(store, Peer::Client)
    }

    fn new(store: TrustStore, peer: Peer) -> Self {
        Self {
            store,
            peer,
            security_level: Some(2),
        }
    }

    /// The security level, or `None` for no key-size and digest checks;
    /// 2 unless set.
    pub fn security_level(mut self, level: Option<u8>) -> Self {
        self.security_level = level;
        self
    }
}

impl CertificateVerifier for PathVerifier {
    fn verify(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        server_name: Option<&str>,
        now: UnixTime,
    ) -> Result<(), Error> {
        let seconds = i64::try_from(now.0).map_err(|_| Error::CertificateExpired)?;
        let time = date_time_from_unix(seconds).map_err(|_| Error::CertificateExpired)?;
        let mut options = VerifyOptions::new(time);
        options.purpose = Some(self.peer.purpose());
        options.security_level = self.security_level;
        if self.peer == Peer::Server {
            let name = server_name.ok_or(Error::BadCertificate)?;
            let identity = ReferenceIdentity::ip(name)
                .or_else(|_| ReferenceIdentity::dns(name))
                .map_err(|_| Error::BadCertificate)?;
            options.identities.push(identity);
        }
        oxi_ssl_x509::verify(end_entity, intermediates, &self.store, &options)
            .map(drop)
            .map_err(|error| verify_error(error.kind()))
    }
}

/// The error, and so the alert, a failed path validation ends the
/// handshake with: the alert of RFC 9846 §6.2 that names the failure, as
/// both oracles send it where the RFC leaves a choice
/// (docs/research/tls13-oracle.md).
fn verify_error(kind: VerifyErrorKind) -> Error {
    match kind {
        VerifyErrorKind::CertHasExpired | VerifyErrorKind::CertNotYetValid => {
            Error::CertificateExpired
        }
        VerifyErrorKind::UnableToGetIssuerCert
        | VerifyErrorKind::UnableToGetIssuerCertLocally
        | VerifyErrorKind::UnableToVerifyLeafSignature
        | VerifyErrorKind::DepthZeroSelfSignedCert
        | VerifyErrorKind::SelfSignedCertInChain => Error::UnknownCa,
        VerifyErrorKind::InvalidPurpose
        | VerifyErrorKind::UnableToDecodeIssuerPublicKey
        | VerifyErrorKind::UnsupportedSignatureAlgorithm => Error::UnsupportedCertificate,
        _ => Error::BadCertificate,
    }
}

/// Receives the secrets of each connection, as `SSL_CTX_set_keylog_callback`
/// does, so a tool such as Wireshark can open recorded traffic.
///
/// `label` is one of the NSS key log labels (`CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
/// `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`,
/// `SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET`). Whatever records the
/// secrets holds every key of the connection.
pub trait KeyLog: Send + Sync {
    /// Records one secret of the connection whose ClientHello carried
    /// `client_random`.
    fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]);
}

/// The suites in the order OpenSSL offers them by default.
const DEFAULT_SUITES: [CipherSuite; 3] = [
    CipherSuite::Aes256GcmSha384,
    CipherSuite::ChaCha20Poly1305Sha256,
    CipherSuite::Aes128GcmSha256,
];

const DEFAULT_GROUPS: [NamedGroup; 8] = [
    NamedGroup::X25519MlKem768,
    NamedGroup::X25519,
    NamedGroup::Secp256r1,
    NamedGroup::X448,
    NamedGroup::Secp384r1,
    NamedGroup::Secp521r1,
    NamedGroup::SecP256r1MlKem768,
    NamedGroup::SecP384r1MlKem1024,
];

const DEFAULT_KEY_SHARES: [NamedGroup; 2] = [NamedGroup::X25519MlKem768, NamedGroup::X25519];

/// Every supported scheme, post-quantum first, in the order the oracle's
/// client lists them.
const DEFAULT_SCHEMES: [SignatureScheme; 26] = [
    SignatureScheme::MlDsa65,
    SignatureScheme::MlDsa87,
    SignatureScheme::MlDsa44,
    SignatureScheme::EcdsaSecp256r1Sha256,
    SignatureScheme::EcdsaSecp384r1Sha384,
    SignatureScheme::EcdsaSecp521r1Sha512,
    SignatureScheme::Ed25519,
    SignatureScheme::Ed448,
    SignatureScheme::RsaPssPssSha256,
    SignatureScheme::RsaPssPssSha384,
    SignatureScheme::RsaPssPssSha512,
    SignatureScheme::RsaPssRsaeSha256,
    SignatureScheme::RsaPssRsaeSha384,
    SignatureScheme::RsaPssRsaeSha512,
    SignatureScheme::SlhDsaSha2_128s,
    SignatureScheme::SlhDsaSha2_128f,
    SignatureScheme::SlhDsaSha2_192s,
    SignatureScheme::SlhDsaSha2_192f,
    SignatureScheme::SlhDsaSha2_256s,
    SignatureScheme::SlhDsaSha2_256f,
    SignatureScheme::SlhDsaShake128s,
    SignatureScheme::SlhDsaShake128f,
    SignatureScheme::SlhDsaShake192s,
    SignatureScheme::SlhDsaShake192f,
    SignatureScheme::SlhDsaShake256s,
    SignatureScheme::SlhDsaShake256f,
];

/// The settings both roles share.
#[derive(Clone)]
struct Common {
    cipher_suites: Vec<CipherSuite>,
    groups: Vec<NamedGroup>,
    signature_schemes: Vec<SignatureScheme>,
    alpn_protocols: Vec<Vec<u8>>,
    key_log: Option<Arc<dyn KeyLog>>,
}

impl Default for Common {
    fn default() -> Self {
        Self {
            cipher_suites: DEFAULT_SUITES.to_vec(),
            groups: DEFAULT_GROUPS.to_vec(),
            signature_schemes: DEFAULT_SCHEMES.to_vec(),
            alpn_protocols: Vec::new(),
            key_log: None,
        }
    }
}

impl Common {
    fn check(&self) -> Result<(), Error> {
        let suites_ok = !self.cipher_suites.is_empty() && !has_duplicates(&self.cipher_suites);
        let groups_ok = !self.groups.is_empty()
            && !has_duplicates(&self.groups)
            && self.groups.iter().all(|group| group.is_supported());
        let schemes_ok = !self.signature_schemes.is_empty()
            && !has_duplicates(&self.signature_schemes)
            && self
                .signature_schemes
                .iter()
                .all(|scheme| scheme.is_supported());
        let alpn_ok = self
            .alpn_protocols
            .iter()
            .all(|name| (1..=255).contains(&name.len()));
        if suites_ok && groups_ok && schemes_ok && alpn_ok {
            Ok(())
        } else {
            Err(Error::InvalidConfig)
        }
    }
}

fn has_duplicates<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(index, item)| items[..index].contains(item))
}

impl fmt::Debug for Common {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Common")
            .field("cipher_suites", &self.cipher_suites)
            .field("groups", &self.groups)
            .field("signature_schemes", &self.signature_schemes)
            .field("alpn_protocols", &self.alpn_protocols.len())
            .field("key_log", &self.key_log.is_some())
            .finish()
    }
}

/// How a client is set up. Build one with [`ClientConfig::builder`],
/// which needs the verifier that checks the server's certificates.
///
/// TLS 1.3 is the only version.
pub struct ClientConfig {
    common: Common,
    key_shares: Vec<NamedGroup>,
    server_name: Option<String>,
    verifier: Arc<dyn CertificateVerifier>,
    certificate: Option<CertifiedKey>,
    middlebox_compatibility: bool,
}

impl ClientConfig {
    /// A builder whose certificates are checked by `verifier`, with the
    /// defaults: the three suites, the groups X25519MLKEM768, x25519,
    /// secp256r1, x448, secp384r1, secp521r1, SecP256r1MLKEM768, and
    /// SecP384r1MLKEM1024 with shares for the first two, every supported
    /// signature scheme, no ALPN, no server name, no client certificate,
    /// and middlebox compatibility mode on.
    pub fn builder(verifier: Arc<dyn CertificateVerifier>) -> ClientConfigBuilder {
        ClientConfigBuilder {
            config: Self {
                common: Common::default(),
                key_shares: DEFAULT_KEY_SHARES.to_vec(),
                server_name: None,
                verifier,
                certificate: None,
                middlebox_compatibility: true,
            },
        }
    }

    pub(crate) fn cipher_suites(&self) -> &[CipherSuite] {
        &self.common.cipher_suites
    }

    pub(crate) fn groups(&self) -> &[NamedGroup] {
        &self.common.groups
    }

    pub(crate) fn key_shares(&self) -> &[NamedGroup] {
        &self.key_shares
    }

    pub(crate) fn signature_schemes(&self) -> &[SignatureScheme] {
        &self.common.signature_schemes
    }

    pub(crate) fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.common.alpn_protocols
    }

    pub(crate) fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub(crate) fn verifier(&self) -> &dyn CertificateVerifier {
        &*self.verifier
    }

    pub(crate) fn certificate(&self) -> Option<&CertifiedKey> {
        self.certificate.as_ref()
    }

    pub(crate) fn middlebox_compatibility(&self) -> bool {
        self.middlebox_compatibility
    }

    pub(crate) fn key_log(&self) -> Option<&dyn KeyLog> {
        self.common.key_log.as_deref()
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("common", &self.common)
            .field("key_shares", &self.key_shares)
            .field("server_name", &self.server_name)
            .field("certificate", &self.certificate)
            .field("middlebox_compatibility", &self.middlebox_compatibility)
            .finish_non_exhaustive()
    }
}

/// Builds a [`ClientConfig`].
#[derive(Debug)]
pub struct ClientConfigBuilder {
    config: ClientConfig,
}

impl ClientConfigBuilder {
    /// The cipher suites to offer, in preference order.
    pub fn cipher_suites(mut self, suites: &[CipherSuite]) -> Self {
        self.config.common.cipher_suites = suites.to_vec();
        self
    }

    /// The groups to offer in `supported_groups`, in preference order.
    pub fn groups(mut self, groups: &[NamedGroup]) -> Self {
        self.config.common.groups = groups.to_vec();
        self
    }

    /// The groups the first ClientHello sends key shares for: a subset of
    /// the groups, in their order.
    pub fn key_shares(mut self, groups: &[NamedGroup]) -> Self {
        self.config.key_shares = groups.to_vec();
        self
    }

    /// The signature schemes to offer in `signature_algorithms`, in
    /// preference order.
    pub fn signature_schemes(mut self, schemes: &[SignatureScheme]) -> Self {
        self.config.common.signature_schemes = schemes.to_vec();
        self
    }

    /// The ALPN protocols to offer, in preference order.
    pub fn alpn_protocols(mut self, protocols: &[&[u8]]) -> Self {
        self.config.common.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
        self
    }

    /// The host name to send in `server_name` and to give the verifier,
    /// which checks the server's certificate against it.
    /// [`PathVerifier::for_servers`] refuses every server when no name is
    /// set.
    pub fn server_name(mut self, name: &str) -> Self {
        self.config.server_name = Some(String::from(name));
        self
    }

    /// The certificate to answer a CertificateRequest with.
    pub fn client_certificate(mut self, certificate: CertifiedKey) -> Self {
        self.config.certificate = Some(certificate);
        self
    }

    /// Whether to send a 32-byte `legacy_session_id` and a
    /// `change_cipher_spec` record ahead of the second flight (Appendix
    /// E.4).
    pub fn middlebox_compatibility(mut self, on: bool) -> Self {
        self.config.middlebox_compatibility = on;
        self
    }

    /// Where to log each connection's secrets.
    pub fn key_log(mut self, key_log: Arc<dyn KeyLog>) -> Self {
        self.config.common.key_log = Some(key_log);
        self
    }

    /// The configuration.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty or repeating list of suites,
    /// groups, or schemes; a group or scheme this crate does not implement;
    /// a key share for a group not offered; an ALPN name of 0 or over 255
    /// bytes; or a server name that is empty or not ASCII.
    pub fn build(self) -> Result<ClientConfig, Error> {
        let config = self.config;
        config.common.check()?;
        let shares_ok = !has_duplicates(&config.key_shares)
            && config
                .key_shares
                .iter()
                .all(|group| config.common.groups.contains(group));
        let name_ok = config
            .server_name
            .as_deref()
            .is_none_or(|name| !name.is_empty() && name.len() <= 0xfff0 && name.is_ascii());
        if !shares_ok || !name_ok {
            return Err(Error::InvalidConfig);
        }
        Ok(config)
    }
}

/// Whether and how a server asks for a client certificate.
#[derive(Clone)]
pub enum ClientAuth {
    /// The server sends no CertificateRequest.
    None,
    /// The server asks; a client that sends no certificate goes on
    /// unauthenticated.
    Optional(Arc<dyn CertificateVerifier>),
    /// The server asks, and a client that sends no certificate is refused
    /// with `certificate_required`.
    Required(Arc<dyn CertificateVerifier>),
}

impl fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Optional(_) => "Optional",
            Self::Required(_) => "Required",
        })
    }
}

/// How a server is set up. Build one with [`ServerConfig::builder`].
pub struct ServerConfig {
    common: Common,
    certificates: Vec<CertifiedKey>,
    client_auth: ClientAuth,
    hello_retry_cookie: bool,
}

impl ServerConfig {
    /// A builder serving `certificates`, chosen in this order by the
    /// client's `signature_algorithms`, with the same defaults as
    /// [`ClientConfig::builder`], no client authentication, and no
    /// cookie.
    pub fn builder(certificates: Vec<CertifiedKey>) -> ServerConfigBuilder {
        ServerConfigBuilder {
            config: Self {
                common: Common::default(),
                certificates,
                client_auth: ClientAuth::None,
                hello_retry_cookie: false,
            },
        }
    }

    pub(crate) fn cipher_suites(&self) -> &[CipherSuite] {
        &self.common.cipher_suites
    }

    pub(crate) fn groups(&self) -> &[NamedGroup] {
        &self.common.groups
    }

    pub(crate) fn signature_schemes(&self) -> &[SignatureScheme] {
        &self.common.signature_schemes
    }

    pub(crate) fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.common.alpn_protocols
    }

    pub(crate) fn certificates(&self) -> &[CertifiedKey] {
        &self.certificates
    }

    pub(crate) fn client_auth(&self) -> &ClientAuth {
        &self.client_auth
    }

    pub(crate) fn hello_retry_cookie(&self) -> bool {
        self.hello_retry_cookie
    }

    pub(crate) fn key_log(&self) -> Option<&dyn KeyLog> {
        self.common.key_log.as_deref()
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("common", &self.common)
            .field("certificates", &self.certificates)
            .field("client_auth", &self.client_auth)
            .field("hello_retry_cookie", &self.hello_retry_cookie)
            .finish()
    }
}

/// Builds a [`ServerConfig`].
#[derive(Debug)]
pub struct ServerConfigBuilder {
    config: ServerConfig,
}

impl ServerConfigBuilder {
    /// The cipher suites to accept, in preference order.
    pub fn cipher_suites(mut self, suites: &[CipherSuite]) -> Self {
        self.config.common.cipher_suites = suites.to_vec();
        self
    }

    /// The groups to accept, in preference order. A group the client sent
    /// a share for wins over a more preferred one it did not; with no such
    /// group, the server asks for the most preferred one in a
    /// HelloRetryRequest.
    pub fn groups(mut self, groups: &[NamedGroup]) -> Self {
        self.config.common.groups = groups.to_vec();
        self
    }

    /// The signature schemes to sign with and to ask a client certificate
    /// to use.
    pub fn signature_schemes(mut self, schemes: &[SignatureScheme]) -> Self {
        self.config.common.signature_schemes = schemes.to_vec();
        self
    }

    /// The ALPN protocols to accept, in preference order.
    pub fn alpn_protocols(mut self, protocols: &[&[u8]]) -> Self {
        self.config.common.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
        self
    }

    /// Whether to ask for a client certificate.
    pub fn client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.config.client_auth = client_auth;
        self
    }

    /// Whether every handshake starts with a HelloRetryRequest that
    /// carries a cookie, which the second ClientHello must echo (§4.3.2),
    /// as `s_server -stateless` does.
    pub fn hello_retry_cookie(mut self, on: bool) -> Self {
        self.config.hello_retry_cookie = on;
        self
    }

    /// Where to log each connection's secrets.
    pub fn key_log(mut self, key_log: Arc<dyn KeyLog>) -> Self {
        self.config.common.key_log = Some(key_log);
        self
    }

    /// The configuration.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for no certificates, or as for
    /// [`ClientConfigBuilder::build`].
    pub fn build(self) -> Result<ServerConfig, Error> {
        let config = self.config;
        config.common.check()?;
        if config.certificates.is_empty() {
            return Err(Error::InvalidConfig);
        }
        Ok(config)
    }
}

/// A boxed generator, as a connection holds it.
pub(crate) type BoxedRng = Box<dyn oxi_ssl_rand::Rng + Send>;
