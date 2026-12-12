//! What a client or a server is set up with: versions, cipher suites,
//! groups, signature schemes, ALPN, the server name, certificates, and the
//! verifier that checks the peer's.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroize;

use oxi_ssl_pkcs::{PrivateKey, PublicKey};
use oxi_ssl_x509::{
    Certificate, Purpose, ReferenceIdentity, TrustStore, VerifyErrorKind, VerifyOptions,
    date_time_from_unix,
};

use crate::chain_check::{self, ChainChecks, Extended, ExtendedCertificate};
use crate::codec::CodeSet;
use crate::resumption::{MAX_TICKET_LIFETIME, SessionCache, TicketIssuer, TicketKeys};
use crate::{
    AntiReplay, CipherSuite, Error, MessageCallback, NamedGroup, ProtocolVersion, SessionStore,
    SignatureScheme, TicketKey, Tls12CipherSuite,
};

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
    tls12_schemes: Vec<SignatureScheme>,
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
        let tls12_schemes = SignatureScheme::ALL
            .iter()
            .copied()
            .filter(|scheme| scheme.is_supported_tls12() && scheme.fits_private_tls12(&key))
            .collect();
        Ok(Self {
            chain,
            key,
            schemes,
            tls12_schemes,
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

    /// The TLS 1.2 scheme to sign with: the first of the peer's `offered`
    /// schemes, in its order, that the key signs with in TLS 1.2 and
    /// `allowed` holds, as OpenSSL follows the peer's preference by default
    /// (SSL_CTX_set_options(3)). Each offered code costs a scan of at most
    /// the key's own few schemes, however long the peer's list.
    pub(crate) fn choose_scheme_tls12(
        &self,
        allowed: &[SignatureScheme],
        offered: impl IntoIterator<Item = u16>,
    ) -> Option<SignatureScheme> {
        let usable: Vec<SignatureScheme> = self
            .tls12_schemes
            .iter()
            .copied()
            .filter(|scheme| allowed.contains(scheme))
            .collect();
        offered
            .into_iter()
            .find_map(|code| usable.iter().copied().find(|scheme| scheme.code() == code))
    }

    /// The TLS 1.3 scheme to sign with in the peer's order: the first of
    /// its `offered` schemes that the key signs with and `allowed` holds.
    pub(crate) fn choose_scheme_by_peer(
        &self,
        allowed: &[SignatureScheme],
        offered: impl IntoIterator<Item = u16>,
    ) -> Option<SignatureScheme> {
        let usable: Vec<SignatureScheme> = self
            .schemes
            .iter()
            .copied()
            .filter(|scheme| allowed.contains(scheme))
            .collect();
        offered
            .into_iter()
            .find_map(|code| usable.iter().copied().find(|scheme| scheme.code() == code))
    }

    /// The TLS 1.2 scheme to sign with in the server's order: the first of
    /// `allowed` that the key signs with in TLS 1.2 and the peer `offered`.
    pub(crate) fn choose_scheme_tls12_by_server(
        &self,
        allowed: &[SignatureScheme],
        offered: &crate::codec::CodeSet,
    ) -> Option<SignatureScheme> {
        allowed
            .iter()
            .copied()
            .find(|scheme| self.tls12_schemes.contains(scheme) && offered.contains(scheme.code()))
    }

    pub(crate) fn key(&self) -> &PrivateKey {
        &self.key
    }

    /// The schemes the key signs with in TLS 1.2.
    pub(crate) fn tls12_schemes(&self) -> &[SignatureScheme] {
        &self.tls12_schemes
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
    /// `ocsp_responses` holds the OCSP responses that came with the chain,
    /// unread: when a TLS 1.3 server stapled any to the client that asked
    /// for them ([`ClientConfigBuilder::status_request`]), one entry per
    /// certificate, end-entity first, `Some` where that certificate's
    /// entry carried one (RFC 9846 §4.4.2.1). It is empty otherwise, and
    /// always in TLS 1.2, whose CertificateStatus follows the Certificate
    /// (RFC 6066 §8): OpenSSL checks a TLS 1.2 chain before that message
    /// too, and
    /// [`Connection::ocsp_responses`](crate::Connection::ocsp_responses)
    /// holds the response once it has come.
    ///
    /// # Errors
    ///
    /// The error the handshake ends with: [`Error::BadCertificate`],
    /// [`Error::UnknownCa`], [`Error::UnsupportedCertificate`], or
    /// [`Error::CertificateUnknown`] for the alerts of the same names.
    fn verify(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        ocsp_responses: &[Option<Vec<u8>>],
        server_name: Option<&str>,
        now: UnixTime,
    ) -> Result<(), Error>;

    /// [`verify`](CertificateVerifier::verify), given `end_entity`'s public
    /// key, which the handshake decodes before the chain is checked, to
    /// check the peer's signature with it: a verifier that needs the key
    /// can take it rather than decode it again. By default it calls
    /// [`verify`](CertificateVerifier::verify), which the handshake calls
    /// only through this.
    ///
    /// # Errors
    ///
    /// Those of [`verify`](CertificateVerifier::verify).
    fn verify_with_key(
        &self,
        end_entity: &Certificate,
        end_entity_key: &PublicKey,
        intermediates: &[Certificate],
        ocsp_responses: &[Option<Vec<u8>>],
        server_name: Option<&str>,
        now: UnixTime,
    ) -> Result<(), Error> {
        let _ = end_entity_key;
        self.verify(end_entity, intermediates, ocsp_responses, server_name, now)
    }
}

/// Whether the OCSP response `response` may be stapled to `chain[index]`,
/// as OpenSSL 4.1.1 matches a response to a certificate: a successful
/// response must name it, in a SingleResponse with its serial number and
/// the hash of its issuer's name under that SingleResponse's own hash
/// (the issuer's key is not compared, as the server may not hold its
/// issuer's certificate); one that is not successful names no certificate
/// and goes with the end-entity certificate alone. A response that does
/// not parse fits nowhere.
pub fn ocsp_response_fits(response: &[u8], chain: &[Certificate], index: usize) -> bool {
    use oxi_ssl_ocsp::{OcspResponse, ResponseStatus};
    let Some(certificate) = chain.get(index) else {
        return false;
    };
    let Ok(parsed) = OcspResponse::from_der(response) else {
        return false;
    };
    if parsed.status() != ResponseStatus::Successful {
        return index == 0;
    }
    let Ok(basic) = parsed.basic() else {
        return false;
    };
    let issuer = certificate.issuer().to_der();
    basic.responses().iter().any(|single| {
        let id = single.cert_id();
        id.serial_number() == certificate.serial_number()
            && id.digest().is_some_and(|digest| {
                let mut hasher = oxi_ssl_hash::Hasher::new(digest);
                hasher.update(&issuer);
                let mut hash = alloc::vec![0; digest.output_len()];
                hasher.finalize_into(&mut hash).is_ok() && hash == id.issuer_name_hash()
            })
    })
}

/// Gives a server the OCSP responses to staple to its certificates (RFC
/// 6066 §8), for a client that asks for them with `status_request`, as
/// OpenSSL's certificate status callback does
/// (SSL_CTX_set_tlsext_status_cb(3)).
///
/// The server calls it once per full handshake, with the chain it chose
/// and the version it runs, and staples what it returns: in TLS 1.3 the
/// response at index `i` goes in the `status_request` of `chain[i]`'s
/// CertificateEntry (RFC 9846 §4.4.2.1), and in TLS 1.2 the end-entity
/// certificate's alone goes in a CertificateStatus after the Certificate,
/// announced in the ServerHello only when there is one. A response that
/// does not fit its certificate ([`ocsp_response_fits`]) is left out, as
/// OpenSSL's server leaves it out. A resumption sends no certificate and
/// staples nothing.
pub trait OcspStapler: Send + Sync {
    /// The DER of an OCSPResponse for each certificate of `chain`,
    /// end-entity first, `None` (or a shorter list) for those it has none
    /// for, in a handshake of `version`.
    ///
    /// A TLS 1.3 response must fit its extension: one over 65,527 bytes
    /// fails the handshake with `internal_error`, as OpenSSL's server fails
    /// it.
    fn ocsp_responses(
        &self,
        chain: &[Certificate],
        version: ProtocolVersion,
    ) -> Vec<Option<Vec<u8>>>;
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

    /// The validation's options at `now`, with `server_name` as the
    /// identity a server's chain must present.
    fn options(&self, server_name: Option<&str>, now: UnixTime) -> Result<VerifyOptions, Error> {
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
        Ok(options)
    }
}

/// A [`PathVerifier`] checks no revocation, so it passes over stapled
/// OCSP responses.
impl CertificateVerifier for PathVerifier {
    fn verify(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        _ocsp_responses: &[Option<Vec<u8>>],
        server_name: Option<&str>,
        now: UnixTime,
    ) -> Result<(), Error> {
        let options = self.options(server_name, now)?;
        oxi_ssl_x509::verify(end_entity, intermediates, &self.store, &options)
            .map(drop)
            .map_err(|error| verify_error(error.kind()))
    }

    /// [`verify`](CertificateVerifier::verify), with the validation taking
    /// `end_entity_key` rather than decoding the key again
    /// ([`oxi_ssl_x509::verify_with_target_key`]).
    fn verify_with_key(
        &self,
        end_entity: &Certificate,
        end_entity_key: &PublicKey,
        intermediates: &[Certificate],
        _ocsp_responses: &[Option<Vec<u8>>],
        server_name: Option<&str>,
        now: UnixTime,
    ) -> Result<(), Error> {
        let options = self.options(server_name, now)?;
        oxi_ssl_x509::verify_with_target_key(
            end_entity,
            end_entity_key,
            intermediates,
            &self.store,
            &options,
        )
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

/// A pre-shared key provisioned outside TLS, for the TLS 1.2 PSK, ECDHE_PSK,
/// and RSA_PSK suites (RFC 4279, RFC 5489) and for TLS 1.3 (RFC 9846
/// §4.3.11): an identity, which the client sends in the clear, and a key,
/// as `s_client -psk_identity ID -psk KEY` and `s_server -psk KEY` give
/// them (openssl-s_client(1)). In TLS 1.3 its binder and early secret are
/// computed under the hash of its suite (§4.3.11, §7.1), so it runs only
/// with the suites of that hash: SHA-256 for a key from
/// [`new`](ExternalPsk::new), the default RFC 9846 §4.3.11 names and the
/// one OpenSSL gives a key from `-psk` (SSL_CTX_set_psk_client_callback(3)),
/// or the hash of the suite given to [`with_suite`](ExternalPsk::with_suite),
/// as a session file's suite gives `-psk_session` its hash
/// (SSL_CTX_set_psk_use_session_callback(3)). It carries no 0-RTT data.
///
/// The key lives in a heap allocation of exactly its length, wiped when
/// the value is dropped.
pub struct ExternalPsk {
    identity: Vec<u8>,
    key: Box<[u8]>,
    suite: CipherSuite,
}

impl ExternalPsk {
    /// The pre-shared key `key`, under `identity`. The caller wipes its
    /// copy of `key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an identity over 65,535 bytes, or a key
    /// that is empty or over 65,535 bytes: the pre-master secret and the
    /// ClientKeyExchange give each a two-byte length.
    pub fn new(identity: &[u8], key: &[u8]) -> Result<Self, Error> {
        if key.is_empty() {
            return Err(Error::InvalidConfig);
        }
        Self::with_suite(identity, key, EXTERNAL_PSK_SUITE)
    }

    /// The pre-shared key `key`, under `identity`, whose TLS 1.3 hash is
    /// that of `suite`: a server takes it only with a suite of that hash,
    /// any of them, as OpenSSL takes a session's key for `-psk_session`.
    /// An empty key is taken here, as OpenSSL takes a session's empty
    /// master secret for `-psk_session`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an identity or a key over 65,535 bytes.
    pub fn with_suite(identity: &[u8], key: &[u8], suite: CipherSuite) -> Result<Self, Error> {
        if identity.len() > 0xffff || key.len() > 0xffff {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            identity: identity.to_vec(),
            key: key.to_vec().into_boxed_slice(),
            suite,
        })
    }

    /// The identity.
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// The suite whose hash the key has in TLS 1.3.
    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }
}

/// The suite of a TLS 1.3 external pre-shared key from
/// [`ExternalPsk::new`], whose hash, SHA-256, its binder and early secret
/// are computed under (RFC 9846 §4.3.11).
pub(crate) const EXTERNAL_PSK_SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;

impl Drop for ExternalPsk {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl fmt::Debug for ExternalPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalPsk")
            .field("identity", &self.identity)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// Receives the secrets of each connection, as `SSL_CTX_set_keylog_callback`
/// does, so a tool such as Wireshark can open recorded traffic.
///
/// A TLS 1.2 connection logs one line, its master secret under
/// `CLIENT_RANDOM`. A TLS 1.3 connection logs its traffic secrets under
/// the NSS key log labels (`CLIENT_EARLY_TRAFFIC_SECRET`,
/// `EARLY_EXPORTER_SECRET`, `CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
/// `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`,
/// `SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET`, and after a KeyUpdate
/// `CLIENT_TRAFFIC_SECRET_N` or `SERVER_TRAFFIC_SECRET_N`). Whatever records
/// the secrets holds every key of the connection.
pub trait KeyLog: Send + Sync {
    /// Records one secret of the connection whose ClientHello carried
    /// `client_random`.
    fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]);

    /// Records the pre-master secret a TLS 1.2 client encrypted to the
    /// server's RSA key, under the first eight bytes of its encryption: the
    /// NSS key log format's `RSA` line, which OpenSSL's client writes for
    /// RSA and RSA_PSK key exchange besides `CLIENT_RANDOM`. A server writes
    /// none, as OpenSSL's does not. This default records nothing.
    fn log_rsa(&self, encrypted_prefix: &[u8; 8], premaster: &[u8]) {
        let _ = (encrypted_prefix, premaster);
    }
}

/// The versions offered by default, as OpenSSL 4.1.1 offers them.
const DEFAULT_VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];

/// The suites OpenSSL offers by default, ChaCha20-Poly1305 first where
/// OpenSSL puts AES-256-GCM: this crate has no AES-NI, which would need
/// `unsafe`, so its AES-256-GCM protects 16 KiB records 36 to 49 times
/// slower than OpenSSL's, and ChaCha20-Poly1305 gives up nothing in
/// security (ADR 0011).
pub(crate) const DEFAULT_SUITES: [CipherSuite; 3] = [
    CipherSuite::ChaCha20Poly1305Sha256,
    CipherSuite::Aes256GcmSha384,
    CipherSuite::Aes128GcmSha256,
];

/// The groups offered and taken by default, in OpenSSL 4.1.1's order: the
/// hybrids, x25519 and secp256r1, the other curves, then ffdhe2048 and
/// ffdhe3072. 4.1.1 leaves SecP384r1MLKEM1024 out and has the SM2 groups;
/// a server takes them in the tuples [`DEFAULT_TUPLE_ENDS`] cuts. The FFDHE
/// groups serve TLS 1.3 and TLS 1.2's DHE suites alike.
const DEFAULT_GROUPS: [NamedGroup; 10] = [
    NamedGroup::X25519MlKem768,
    NamedGroup::SecP256r1MlKem768,
    NamedGroup::SecP384r1MlKem1024,
    NamedGroup::X25519,
    NamedGroup::Secp256r1,
    NamedGroup::X448,
    NamedGroup::Secp384r1,
    NamedGroup::Secp521r1,
    NamedGroup::Ffdhe2048,
    NamedGroup::Ffdhe3072,
];

/// Where each of a server's default tuples ends in [`DEFAULT_GROUPS`]: the
/// hybrids / x25519 and secp256r1 / x448, secp384r1, and secp521r1 /
/// ffdhe2048 and ffdhe3072, as 4.1.1's server takes its default groups.
const DEFAULT_TUPLE_ENDS: [usize; 4] = [3, 5, 8, 10];

const DEFAULT_KEY_SHARES: [NamedGroup; 2] = [NamedGroup::X25519MlKem768, NamedGroup::X25519];

/// Every supported scheme, post-quantum first, in the order the oracle's
/// client lists them: the TLS 1.3 CertificateVerify schemes, and the
/// `rsa_pkcs1` ones TLS 1.2 signs with too.
pub(crate) const DEFAULT_SCHEMES: [SignatureScheme; 29] = [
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
    SignatureScheme::RsaPkcs1Sha256,
    SignatureScheme::RsaPkcs1Sha384,
    SignatureScheme::RsaPkcs1Sha512,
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
    versions: Vec<ProtocolVersion>,
    tls12_cipher_suites: Vec<Tls12CipherSuite>,
    extended_master_secret: bool,
    encrypt_then_mac: bool,
    cipher_suites: Vec<CipherSuite>,
    groups: Vec<NamedGroup>,
    /// Where each tuple of `groups` ends: groups of comparable strength,
    /// which a server goes through in order (SSL_CTX_set1_groups_list(3)).
    /// A client lists `groups` in order and passes over the tuples.
    tuple_ends: Vec<usize>,
    signature_schemes: Vec<SignatureScheme>,
    /// The schemes of client authentication (`-client_sigalgs`): those a
    /// server's CertificateRequest names and a client signs with; when
    /// unset, `signature_schemes`.
    client_signature_schemes: Option<Vec<SignatureScheme>>,
    alpn_protocols: Vec<Vec<u8>>,
    key_log: Option<Arc<dyn KeyLog>>,
    message_callback: Option<Arc<dyn MessageCallback>>,
    psk_ke: bool,
    record_size_limit: Option<u16>,
    /// The most content this side puts in one record it sends, from 512
    /// to 2^14, as `SSL_CTX_set_max_send_fragment` sets.
    max_send_fragment: u16,
    /// TLS 1.3's record padding.
    padding: Padding,
}

/// TLS 1.3's record padding (§5.4): each protected record's
/// `TLSInnerPlaintext` is padded with zeros to a multiple of a block, one
/// for application data and one for handshake messages and alerts, as
/// `SSL_CTX_set_block_padding_ex` pads; a block of 0 or 1 pads nothing. A
/// record is never padded past what may be sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Padding {
    pub(crate) application: u16,
    pub(crate) handshake: u16,
}

/// The most a record padding block may be: 2^14.
const MAX_PADDING_BLOCK: u16 = 1 << 14;
/// The least `max_send_fragment`, as OpenSSL takes it.
const MIN_SEND_FRAGMENT: u16 = 512;

impl Default for Common {
    fn default() -> Self {
        Self {
            versions: DEFAULT_VERSIONS.to_vec(),
            tls12_cipher_suites: Tls12CipherSuite::DEFAULT.to_vec(),
            extended_master_secret: true,
            encrypt_then_mac: true,
            cipher_suites: DEFAULT_SUITES.to_vec(),
            groups: DEFAULT_GROUPS.to_vec(),
            tuple_ends: DEFAULT_TUPLE_ENDS.to_vec(),
            signature_schemes: DEFAULT_SCHEMES.to_vec(),
            client_signature_schemes: None,
            alpn_protocols: Vec::new(),
            key_log: None,
            message_callback: None,
            psk_ke: false,
            record_size_limit: None,
            max_send_fragment: 1 << 14,
            padding: Padding::default(),
        }
    }
}

/// The largest `record_size_limit` in TLS 1.3 (RFC 8449 §4): a whole
/// `TLSInnerPlaintext`, 2^14 bytes of content and its type.
pub(crate) const MAX_RECORD_SIZE_LIMIT: u16 = (1 << 14) + 1;

impl Common {
    fn check(&self) -> Result<(), Error> {
        let versions_ok = !self.versions.is_empty() && !has_duplicates(&self.versions);
        let tls12_ok = !self.offers(ProtocolVersion::Tls12)
            || (!self.tls12_cipher_suites.is_empty() && !has_duplicates(&self.tls12_cipher_suites));
        let suites_ok = !self.cipher_suites.is_empty() && !has_duplicates(&self.cipher_suites);
        let groups_ok = !self.groups.is_empty()
            && !has_duplicates(&self.groups)
            && self.groups.iter().all(|group| group.is_supported())
            && self.tuple_ends.first().is_some_and(|&end| end > 0)
            && self.tuple_ends.windows(2).all(|pair| pair[0] < pair[1])
            && self.tuple_ends.last() == Some(&self.groups.len());
        let schemes_ok = [
            Some(&self.signature_schemes),
            self.client_signature_schemes.as_ref(),
        ]
        .into_iter()
        .flatten()
        .all(|schemes| {
            !schemes.is_empty()
                && !has_duplicates(schemes)
                && schemes
                    .iter()
                    .all(|scheme| scheme.is_supported() || scheme.is_supported_tls12())
        });
        let alpn_ok = self
            .alpn_protocols
            .iter()
            .all(|name| (1..=255).contains(&name.len()));
        let limit_ok = self.record_size_limit.is_none_or(|limit| {
            (crate::extension::MIN_RECORD_SIZE_LIMIT..=MAX_RECORD_SIZE_LIMIT).contains(&limit)
        });
        let send_ok = (MIN_SEND_FRAGMENT..=1 << 14).contains(&self.max_send_fragment)
            && self.padding.application <= MAX_PADDING_BLOCK
            && self.padding.handshake <= MAX_PADDING_BLOCK;
        if versions_ok
            && tls12_ok
            && suites_ok
            && groups_ok
            && schemes_ok
            && alpn_ok
            && limit_ok
            && send_ok
        {
            Ok(())
        } else {
            Err(Error::InvalidConfig)
        }
    }
}

impl Common {
    /// What the record writer of a connection under this configuration
    /// starts with: the most content in a record, and the padding.
    pub(crate) fn writer_settings(&self) -> (usize, Padding) {
        (usize::from(self.max_send_fragment), self.padding)
    }

    pub(crate) fn offers(&self, version: ProtocolVersion) -> bool {
        self.versions.contains(&version)
    }

    /// The schemes of client authentication.
    pub(crate) fn client_schemes(&self) -> &[SignatureScheme] {
        self.client_signature_schemes
            .as_deref()
            .unwrap_or(&self.signature_schemes)
    }

    /// Sets the groups, in one tuple.
    fn set_groups(&mut self, groups: &[NamedGroup]) {
        self.groups = groups.to_vec();
        self.tuple_ends = alloc::vec![groups.len()];
    }

    /// The groups in their tuples, most preferred first.
    fn group_tuples(&self) -> impl Iterator<Item = &[NamedGroup]> {
        let mut start = 0;
        self.tuple_ends.iter().map(move |&end| {
            let tuple = self.groups.get(start..end).unwrap_or_default();
            start = end;
            tuple
        })
    }

    /// Whether the groups hold an FFDHE group, which TLS 1.2's DHE and
    /// DHE_PSK suites need.
    pub(crate) fn has_ffdhe(&self) -> bool {
        self.groups.iter().any(|group| group.ffdhe().is_some())
    }

    /// The highest version offered.
    pub(crate) fn highest_version(&self) -> ProtocolVersion {
        self.versions
            .iter()
            .copied()
            .max_by_key(|version| version.code())
            .unwrap_or(ProtocolVersion::Tls13)
    }
}

/// Whether a CertificateRequest can list `authorities`: each name and the
/// list in a field of 16-bit length (RFC 9846 §4.2.4), and in TLS 1.3
/// (`tls13`) the list's extension beside that of the `schemes` signature
/// schemes, in an extension block of 16-bit length (§4.3.2).
fn request_authorities_fit(authorities: &[Vec<u8>], tls13: bool, schemes: usize) -> bool {
    // Each extension's type and length, and each list's length.
    let beside = 4 + 2 + 2 * schemes;
    let room = if tls13 {
        0xffff_usize.saturating_sub(beside + 4)
    } else {
        0xffff + 2
    };
    authorities_fit(authorities, room)
}

/// Whether a list of `authorities` fits in `room` bytes with its own
/// length (RFC 9846 §4.2.4): each name 1 to 2^16 - 1 bytes with its own
/// length, the list's contents at most 2^16 - 1.
fn authorities_fit(authorities: &[Vec<u8>], room: usize) -> bool {
    let total: usize = authorities.iter().map(|name| name.len() + 2).sum();
    authorities
        .iter()
        .all(|name| (1..=0xffff).contains(&name.len()))
        && total <= 0xffff
        && total + 2 <= room
}

/// The candidates both sides take, `ours` in the order the server follows:
/// its own (`by_server`), or that of the client's `offered` codes. Each
/// offered code costs a scan of `ours`, which a configuration holds to a
/// few dozen, however long the client's list.
pub(crate) fn in_order<T: Copy>(
    ours: &[T],
    code: impl Fn(T) -> u16,
    offered: impl IntoIterator<Item = u16>,
    by_server: bool,
) -> Vec<T> {
    let offered = offered.into_iter();
    if by_server {
        let offered: crate::codec::CodeSet = offered.collect();
        ours.iter()
            .copied()
            .filter(|&item| offered.contains(code(item)))
            .collect()
    } else {
        let mut taken: Vec<T> = Vec::new();
        for wanted in offered {
            if let Some(&item) = ours.iter().find(|&&item| code(item) == wanted)
                && !taken.iter().any(|&kept| code(kept) == wanted)
            {
                taken.push(item);
            }
        }
        taken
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
            .field("versions", &self.versions)
            .field("tls12_cipher_suites", &self.tls12_cipher_suites)
            .field("extended_master_secret", &self.extended_master_secret)
            .field("encrypt_then_mac", &self.encrypt_then_mac)
            .field("cipher_suites", &self.cipher_suites)
            .field("groups", &self.groups)
            .field("signature_schemes", &self.signature_schemes)
            .field("client_signature_schemes", &self.client_signature_schemes)
            .field("alpn_protocols", &self.alpn_protocols.len())
            .field("key_log", &self.key_log.is_some())
            .field("message_callback", &self.message_callback.is_some())
            .field("psk_ke", &self.psk_ke)
            .field("record_size_limit", &self.record_size_limit)
            .field("max_send_fragment", &self.max_send_fragment)
            .field("padding", &self.padding)
            .finish()
    }
}

/// How a client is set up. Build one with [`ClientConfig::builder`],
/// which needs the verifier that checks the server's certificates.
///
/// The client offers TLS 1.3 and TLS 1.2 unless
/// [`protocol_versions`](ClientConfigBuilder::protocol_versions) says
/// otherwise.
pub struct ClientConfig {
    common: Common,
    key_shares: Vec<NamedGroup>,
    server_name: Option<String>,
    verifier: Arc<dyn CertificateVerifier>,
    certificate: Option<CertifiedKey>,
    middlebox_compatibility: bool,
    session_store: Option<Arc<dyn SessionStore>>,
    early_data: bool,
    post_handshake_auth: bool,
    psk: Option<Arc<ExternalPsk>>,
    /// The pre-shared key TLS 1.3 offers in place of `psk`'s.
    tls13_psk: Option<Arc<ExternalPsk>>,
    tls12_session_tickets: bool,
    status_request: bool,
    /// The `max_fragment_length` code to offer (RFC 6066 §4), 1 to 4.
    max_fragment_length: Option<u8>,
    grease: bool,
    fallback_scsv: bool,
    /// The DER names a TLS 1.3 ClientHello's `certificate_authorities`
    /// lists.
    certificate_authorities: Vec<Vec<u8>>,
    /// Extended certificates, which replace `certificate` when set.
    extended: Option<Extended>,
    /// Whether every flag of an extended certificate's check counts.
    strict: bool,
}

impl ClientConfig {
    /// A builder whose certificates are checked by `verifier`, with the
    /// defaults: the three suites, the groups X25519MLKEM768,
    /// SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519, secp256r1, x448,
    /// secp384r1, secp521r1, ffdhe2048, and ffdhe3072 with shares for
    /// X25519MLKEM768 and x25519, every supported
    /// signature scheme, no ALPN, no server name, no client certificate,
    /// middlebox compatibility mode on, no session store (so no
    /// resumption), no 0-RTT data, no post-handshake authentication, and no
    /// `record_size_limit`.
    pub fn builder(verifier: Arc<dyn CertificateVerifier>) -> ClientConfigBuilder {
        ClientConfigBuilder {
            config: Self {
                common: Common::default(),
                key_shares: DEFAULT_KEY_SHARES.to_vec(),
                server_name: None,
                verifier,
                certificate: None,
                middlebox_compatibility: true,
                session_store: None,
                early_data: false,
                post_handshake_auth: false,
                psk: None,
                tls13_psk: None,
                tls12_session_tickets: true,
                status_request: false,
                max_fragment_length: None,
                grease: false,
                fallback_scsv: false,
                certificate_authorities: Vec::new(),
                extended: None,
                strict: false,
            },
        }
    }

    pub(crate) fn offers(&self, version: ProtocolVersion) -> bool {
        self.common.offers(version)
    }

    pub(crate) fn status_request(&self) -> bool {
        self.status_request
    }

    /// The TLS 1.2 suites the client offers: those configured, without
    /// the pre-shared-key ones when it has no pre-shared key, and without
    /// the DHE ones when it has no FFDHE group.
    pub(crate) fn tls12_cipher_suites(&self) -> impl Iterator<Item = Tls12CipherSuite> + '_ {
        self.common
            .tls12_cipher_suites
            .iter()
            .copied()
            .filter(|suite| self.psk.is_some() || !suite.key_exchange().uses_psk())
            .filter(|suite| self.common.has_ffdhe() || !suite.key_exchange().uses_dhe())
    }

    /// Whether the client offers `suite`.
    pub(crate) fn offers_tls12_suite(&self, suite: Tls12CipherSuite) -> bool {
        self.tls12_cipher_suites().any(|offered| offered == suite)
    }

    pub(crate) fn extended_master_secret(&self) -> bool {
        self.common.extended_master_secret
    }

    pub(crate) fn encrypt_then_mac(&self) -> bool {
        self.common.encrypt_then_mac
    }

    pub(crate) fn psk(&self) -> Option<&ExternalPsk> {
        self.psk.as_deref()
    }

    /// The external pre-shared key a TLS 1.3 ClientHello offers, when the
    /// client offers TLS 1.3: the TLS 1.3 one, or else the one TLS 1.2
    /// shares. It is offered whatever suites the client offers, as
    /// OpenSSL's client offers it; a server that picks a suite of another
    /// hash passes it over.
    pub(crate) fn tls13_psk(&self) -> Option<&Arc<ExternalPsk>> {
        self.tls13_psk
            .as_ref()
            .or(self.psk.as_ref())
            .filter(|_| self.offers(ProtocolVersion::Tls13))
    }

    /// Whether the client asks for and resumes with TLS 1.2 session
    /// tickets: it has a session store and the setting is on.
    pub(crate) fn tls12_session_tickets(&self) -> bool {
        self.tls12_session_tickets && self.session_store.is_some()
    }

    pub(crate) fn cipher_suites(&self) -> &[CipherSuite] {
        &self.common.cipher_suites
    }

    pub(crate) fn groups(&self) -> &[NamedGroup] {
        &self.common.groups
    }

    /// Whether the ClientHello lists the FFDHE groups (RFC 7919 §3): one
    /// that offers TLS 1.3 lists every group, and one of TLS 1.2 alone
    /// lists them when it offers a DHE suite.
    pub(crate) fn lists_ffdhe(&self) -> bool {
        self.offers(ProtocolVersion::Tls13)
            || self
                .tls12_cipher_suites()
                .any(|suite| suite.key_exchange().uses_dhe())
    }

    /// The groups the client sends key shares for, first first.
    pub fn key_shares(&self) -> &[NamedGroup] {
        &self.key_shares
    }

    pub(crate) fn signature_schemes(&self) -> &[SignatureScheme] {
        &self.common.signature_schemes
    }

    /// The schemes the client signs its CertificateVerify with, in its
    /// order of preference.
    pub(crate) fn client_signature_schemes(&self) -> &[SignatureScheme] {
        self.common.client_schemes()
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

    pub(crate) fn message_callback(&self) -> Option<&dyn MessageCallback> {
        self.common.message_callback.as_deref()
    }

    pub(crate) fn highest_version(&self) -> ProtocolVersion {
        self.common.highest_version()
    }

    pub(crate) fn session_store(&self) -> Option<&dyn SessionStore> {
        self.session_store.as_deref()
    }

    pub(crate) fn early_data(&self) -> bool {
        self.early_data
    }

    pub(crate) fn psk_ke(&self) -> bool {
        self.common.psk_ke
    }

    pub(crate) fn post_handshake_auth(&self) -> bool {
        self.post_handshake_auth
    }

    pub(crate) fn record_size_limit(&self) -> Option<u16> {
        self.common.record_size_limit
    }

    pub(crate) fn writer_settings(&self) -> (usize, Padding) {
        self.common.writer_settings()
    }

    /// The `max_fragment_length` code the client offers, 1 to 4.
    pub(crate) fn max_fragment_length(&self) -> Option<u8> {
        self.max_fragment_length
    }

    pub(crate) fn grease(&self) -> bool {
        self.grease
    }

    pub(crate) fn fallback_scsv(&self) -> bool {
        self.fallback_scsv
    }

    pub(crate) fn certificate_authorities(&self) -> &[Vec<u8>] {
        &self.certificate_authorities
    }

    /// The certificate to answer a CertificateRequest with, and the scheme
    /// it signs its CertificateVerify with, or `None` for an empty
    /// Certificate. `requested` holds the request's schemes in its order,
    /// `authorities` the names it lists and, in TLS 1.2, `types` its
    /// certificate types. The certificate is the configured one, or among
    /// the extended certificates, each checked and reported, the first
    /// found valid that signs with a scheme the request takes: in TLS 1.3
    /// the client's first such scheme, in TLS 1.2 the server's, of a
    /// certificate type the request names.
    ///
    /// # Errors
    ///
    /// The error a check's report returned.
    pub(crate) fn answer(
        &self,
        tls13: bool,
        requested: &[u16],
        authorities: Option<&[Vec<u8>]>,
        types: Option<&[u8]>,
    ) -> Result<Option<(&CertifiedKey, SignatureScheme)>, Error> {
        let offered: CodeSet = requested.iter().copied().collect();
        let pick = |certified: &CertifiedKey| -> Option<SignatureScheme> {
            if tls13 {
                certified.choose_scheme(self.client_signature_schemes(), |scheme| {
                    offered.contains(scheme.code())
                })
            } else {
                let kind = crate::Tls12Authentication::of_private(certified.key())?;
                if !types
                    .unwrap_or_default()
                    .contains(&kind.certificate_type()?)
                {
                    return None;
                }
                certified
                    .choose_scheme_tls12(self.client_signature_schemes(), requested.iter().copied())
            }
        };
        let Some(extended) = &self.extended else {
            return Ok(self
                .certificate()
                .and_then(|certified| pick(certified).map(|scheme| (certified, scheme))));
        };
        let shared = chain_check::shared_schemes(
            requested.iter().copied(),
            self.client_signature_schemes(),
            tls13,
        );
        let offer = chain_check::Offer {
            tls13,
            schemes: &shared,
            cert_schemes: &offered,
            groups: None,
            authorities,
            certificate_types: if tls13 { Some(&[]) } else { types },
            strict: self.strict,
        };
        let valid = extended.select(&offer)?;
        Ok(valid.into_iter().find_map(|index| {
            let certified = extended.certificates[index].certified();
            pick(certified).map(|scheme| (certified, scheme))
        }))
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
            .field("session_store", &self.session_store.is_some())
            .field("early_data", &self.early_data)
            .field("post_handshake_auth", &self.post_handshake_auth)
            .field("psk", &self.psk)
            .field("tls13_psk", &self.tls13_psk)
            .field("tls12_session_tickets", &self.tls12_session_tickets)
            .field("status_request", &self.status_request)
            .field("max_fragment_length", &self.max_fragment_length)
            .field("grease", &self.grease)
            .field("fallback_scsv", &self.fallback_scsv)
            .finish_non_exhaustive()
    }
}

/// Builds a [`ClientConfig`].
#[derive(Debug)]
pub struct ClientConfigBuilder {
    config: ClientConfig,
}

impl ClientConfigBuilder {
    /// The versions to offer (client) or take (server), as OpenSSL's
    /// minimum and maximum protocol versions allow them: TLS 1.3 and TLS
    /// 1.2 unless set. A server takes the highest the client offers too
    /// (RFC 9846 §4.3.1).
    pub fn protocol_versions(mut self, versions: &[ProtocolVersion]) -> Self {
        self.config.common.versions = versions.to_vec();
        self
    }

    /// The TLS 1.2 cipher suites to offer, in preference order:
    /// [`Tls12CipherSuite::DEFAULT`] unless set, OpenSSL 4.1.1's DEFAULT
    /// list with the ChaCha20-Poly1305 suites first.
    pub fn tls12_cipher_suites(mut self, suites: &[Tls12CipherSuite]) -> Self {
        self.config.common.tls12_cipher_suites = suites.to_vec();
        self
    }

    /// Whether to offer (client) or answer (server) the extended master
    /// secret of TLS 1.2 (RFC 7627); on unless set. A handshake whose peer
    /// does not offer it goes on with the standard master secret, as
    /// OpenSSL's does (RFC 7627 §5.2).
    pub fn extended_master_secret(mut self, on: bool) -> Self {
        self.config.common.extended_master_secret = on;
        self
    }

    /// Whether to offer (client) or answer (server) encrypt-then-MAC for
    /// TLS 1.2's CBC suites (RFC 7366); on unless set.
    pub fn encrypt_then_mac(mut self, on: bool) -> Self {
        self.config.common.encrypt_then_mac = on;
        self
    }

    /// The TLS 1.3 cipher suites to offer, in preference order:
    /// ChaCha20-Poly1305, AES-256-GCM, and AES-128-GCM unless set, OpenSSL
    /// 4.1.1's three with ChaCha20-Poly1305 first.
    pub fn cipher_suites(mut self, suites: &[CipherSuite]) -> Self {
        self.config.common.cipher_suites = suites.to_vec();
        self
    }

    /// The groups to offer in `supported_groups`, in preference order. The
    /// FFDHE groups among them (RFC 7919) serve TLS 1.3 and TLS 1.2's DHE
    /// and DHE_PSK suites alike: without one, no DHE suite is offered. A
    /// ClientHello of TLS 1.2 alone lists the ECDHE groups with an ECC
    /// suite and the FFDHE groups with a DHE suite. From a TLS 1.2 server,
    /// the client takes the FFDHE groups listed here and the MODP groups of
    /// RFC 3526 of 2048 bits or more, which a server that does not know RFC
    /// 7919 picks, and no other finite-field group.
    pub fn groups(mut self, groups: &[NamedGroup]) -> Self {
        self.config.common.set_groups(groups);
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

    /// The signature schemes the client signs its certificate's
    /// CertificateVerify with, in preference order, among those the
    /// server's CertificateRequest names, as `s_client -client_sigalgs`
    /// sets them; by default those of
    /// [`signature_schemes`](ClientConfigBuilder::signature_schemes).
    pub fn client_signature_schemes(mut self, schemes: &[SignatureScheme]) -> Self {
        self.config.common.client_signature_schemes = Some(schemes.to_vec());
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

    /// The certificate authorities a TLS 1.3 ClientHello names in
    /// `certificate_authorities` (RFC 9846 §4.2.4), by the subjects of
    /// `authorities`, as `s_client -requestCAfile` names those of its file;
    /// none by default, and never in TLS 1.2, which has no such extension.
    pub fn certificate_authorities(mut self, authorities: &[Certificate]) -> Self {
        self.config.certificate_authorities = authorities
            .iter()
            .map(|authority| authority.subject().to_der())
            .collect();
        self
    }

    /// Extended certificates, as `s_client -xcert` gives them: when a
    /// CertificateRequest comes, each is checked against it ([`ChainCheck`](crate::ChainCheck))
    /// and the check reported to `checks`, in order, and the client answers
    /// with one found valid in place of
    /// [`client_certificate`](ClientConfigBuilder::client_certificate)'s,
    /// or with no certificate when none is.
    pub fn extended_client_certificates(
        mut self,
        certificates: Vec<ExtendedCertificate>,
        checks: Arc<dyn ChainChecks>,
    ) -> Self {
        self.config.extended = Some(Extended {
            certificates: certificates.into(),
            checks,
        });
        self
    }

    /// Whether an extended client certificate is valid only when every
    /// flag of its check holds, as under `s_client -strict`; off by
    /// default.
    pub fn strict(mut self, on: bool) -> Self {
        self.config.strict = on;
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

    /// Where to report each record header, inner content type, and
    /// message the connections send and receive, as OpenSSL's message
    /// callback reports them (SSL_CTX_set_msg_callback(3)).
    pub fn message_callback(mut self, callback: Arc<dyn MessageCallback>) -> Self {
        self.config.common.message_callback = Some(callback);
        self
    }

    /// Where to keep the session tickets servers send, and to take one
    /// from for each new connection to the same server name. With a store
    /// the client sends `psk_key_exchange_modes`, which asks the server for
    /// tickets (§4.3.9), and resumes with a ticket the store holds for its
    /// server name, if one is still valid and its suite's hash is among the
    /// suites offered.
    pub fn session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.config.session_store = Some(store);
        self
    }

    /// Whether to offer 0-RTT data (§2.3) when the ticket the client
    /// resumes with allows it, its suite is offered, and its ALPN protocol,
    /// if any, is offered too. The data goes in with
    /// [`Connection::send_early_data`](crate::Connection::send_early_data)
    /// before the handshake ends. 0-RTT data has no forward secrecy and
    /// can be replayed to a server that keeps no record of it (§8): send
    /// only what is safe to replay.
    pub fn early_data(mut self, on: bool) -> Self {
        self.config.early_data = on;
        self
    }

    /// Whether to also offer `psk_ke`, resumption with no fresh key
    /// exchange (§4.3.9), next to `psk_dhe_ke`, which is always offered.
    ///
    /// This gives up forward secrecy for the resumed session: its keys come
    /// from the ticket's PSK alone, so anyone who later learns the PSK, or
    /// the key the server sealed the ticket with, can read all of its
    /// traffic. It also gives up the post-quantum key exchange of the
    /// session the ticket came from.
    pub fn psk_ke(mut self, on: bool) -> Self {
        self.config.common.psk_ke = on;
        self
    }

    /// Whether to send `post_handshake_auth` (§4.3.6), which lets the
    /// server ask for a certificate after the handshake; the client answers
    /// with its [`client_certificate`](ClientConfigBuilder::client_certificate),
    /// or with none.
    pub fn post_handshake_auth(mut self, on: bool) -> Self {
        self.config.post_handshake_auth = on;
        self
    }

    /// The `record_size_limit` to send (RFC 8449): the most bytes of
    /// `TLSInnerPlaintext` the client takes in a protected record, from 64
    /// to 2^14 + 1. A server that answers with its own limit holds its
    /// records to this one, and a larger record from it is refused with
    /// `record_overflow`.
    pub fn record_size_limit(mut self, limit: u16) -> Self {
        self.config.common.record_size_limit = Some(limit);
        self
    }

    /// The most content the client puts in one record it sends, its
    /// ClientHello included, from 512 to 2^14 (2^14 by default), as
    /// `s_client -max_send_frag` sets.
    pub fn max_send_fragment(mut self, len: u16) -> Self {
        self.config.common.max_send_fragment = len;
        self
    }

    /// TLS 1.3's record padding (§5.4): each protected record the client
    /// sends is padded with zeros to a multiple of `application` bytes for
    /// application data and of `handshake` bytes for handshake messages
    /// and alerts, up to 2^14 each; 0 or 1 pads nothing, the default. A
    /// record is never padded past what the peer takes. As `s_client
    /// -record_padding` pads.
    pub fn record_padding(mut self, application: u16, handshake: u16) -> Self {
        self.config.common.padding = Padding {
            application,
            handshake,
        };
        self
    }

    /// Offers `max_fragment_length` (RFC 6066 §4) of `len` bytes, 512,
    /// 1024, 2048, or 4096, as `s_client -maxfraglen` does. A server that
    /// agrees answers with the same length, and from then on neither side
    /// sends a record of more content; a record of more from the server is
    /// refused with `record_overflow`, and an answer of another length with
    /// `illegal_parameter`.
    pub fn max_fragment_length(mut self, len: u16) -> Self {
        self.config.max_fragment_length = match len {
            512 => Some(1),
            1024 => Some(2),
            2048 => Some(3),
            4096 => Some(4),
            _ => Some(0),
        };
        self
    }

    /// Sends GREASE values (RFC 8701) in each ClientHello, as `s_client
    /// -grease` does: a reserved value first among the suites, the groups,
    /// the versions and the key shares, last among the signature schemes,
    /// and two reserved extensions, drawn anew for each connection. A
    /// server that answers with one is refused, as RFC 8701 §3.1 asks.
    pub fn grease(mut self, on: bool) -> Self {
        self.config.grease = on;
        self
    }

    /// Sends `TLS_FALLBACK_SCSV` (RFC 7507) last among the suites, as
    /// `s_client -fallback_scsv` does, for a client that retries with a
    /// lower version than it would offer: a server of a higher version
    /// then refuses it with `inappropriate_fallback`.
    pub fn fallback_scsv(mut self, on: bool) -> Self {
        self.config.fallback_scsv = on;
        self
    }

    /// The pre-shared key for the TLS 1.2 PSK, ECDHE_PSK, and RSA_PSK
    /// suites, which the client offers only with one (RFC 4279). The
    /// server's identity hint, if it sends one, is passed over, as
    /// `s_client -psk` does.
    ///
    /// A client of TLS 1.3 also offers it in `pre_shared_key` (§4.3.11),
    /// with an `obfuscated_ticket_age` of 0, unless
    /// [`tls13_psk`](ClientConfigBuilder::tls13_psk) gives TLS 1.3 a key of
    /// its own; after a ticket from the session store, if it has one, as
    /// `s_client -psk -sess_in` does. It is offered whatever suites the
    /// client offers, as OpenSSL's client offers it, and a server that
    /// picks a suite of another hash than the key's passes it over. A
    /// server that takes it sends no certificate. `psk_dhe_ke` is offered,
    /// and `psk_ke` too with [`psk_ke`](ClientConfigBuilder::psk_ke), as
    /// `s_client -allow_no_dhe_kex` does.
    pub fn psk(mut self, psk: ExternalPsk) -> Self {
        self.config.psk = Some(Arc::new(psk));
        self
    }

    /// The pre-shared key TLS 1.3 offers, in place of
    /// [`psk`](ClientConfigBuilder::psk)'s, which then serves TLS 1.2
    /// alone: as `s_client -psk_session` offers a session file's key under
    /// its suite's hash ([`ExternalPsk::with_suite`]).
    pub fn tls13_psk(mut self, psk: ExternalPsk) -> Self {
        self.config.tls13_psk = Some(Arc::new(psk));
        self
    }

    /// Whether to ask a TLS 1.2 server for a session ticket and resume with
    /// it (RFC 5077), when the client has a session store; on unless set.
    /// Off, the client resumes by session ID alone, as `s_client
    /// -no_ticket` does. TLS 1.3 resumes with tickets whatever this says.
    pub fn tls12_session_tickets(mut self, on: bool) -> Self {
        self.config.tls12_session_tickets = on;
        self
    }

    /// Whether to ask the server for the OCSP response of its certificate
    /// (`status_request`, RFC 6066 §8), as `s_client -status` does; off
    /// unless set. The response the server staples reaches the verifier in
    /// TLS 1.3 and
    /// [`Connection::ocsp_responses`](crate::Connection::ocsp_responses)
    /// in both versions. A TLS 1.2 CertificateStatus over 16 KiB ends the
    /// handshake with `illegal_parameter`, as both oracles end it, and a
    /// stapled response the client did not ask for with
    /// `unsupported_extension` (TLS 1.3) or `unexpected_message` (TLS 1.2).
    pub fn status_request(mut self, on: bool) -> Self {
        self.config.status_request = on;
        self
    }

    /// The configuration.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty or repeating list of suites,
    /// groups, or schemes; a group or scheme this crate does not implement;
    /// a key share for a group not offered; an ALPN name of 0 or over 255
    /// bytes; a server name that is empty or not ASCII; a
    /// `record_size_limit` outside 64 to 2^14 + 1; a `max_send_fragment`
    /// outside 512 to 2^14; a padding block over 2^14; a
    /// `max_fragment_length` other than 512, 1024, 2048, and 4096; or
    /// certificate authorities whose names an extension block cannot hold.
    /// A ClientHello whose extensions together outgrow their block, as
    /// such names beside a large offer can make it, is refused with the
    /// same error before anything is sent.
    pub fn build(self) -> Result<ClientConfig, Error> {
        let config = self.config;
        config.common.check()?;
        // Key shares are TLS 1.3's: a client of TLS 1.2 alone sends none.
        let shares_ok = !config.common.offers(ProtocolVersion::Tls13)
            || (!has_duplicates(&config.key_shares)
                && config
                    .key_shares
                    .iter()
                    .all(|group| config.common.groups.contains(group)));
        let name_ok = config
            .server_name
            .as_deref()
            .is_none_or(|name| !name.is_empty() && name.len() <= 0xfff0 && name.is_ascii());
        let fragment_ok = config.max_fragment_length != Some(0);
        // The list beside its own extension header in an extension block.
        let authorities_ok = authorities_fit(&config.certificate_authorities, 0xffff - 4);
        if !shares_ok || !name_ok || !fragment_ok || !authorities_ok {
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

/// `candidates` in the order a client's `order` of schemes ranks them: by
/// the first code it lists that `usable` gives for each, as OpenSSL picks
/// among a server's certificates by the client's preference (`s_server
/// -cert` and `-dcert`); those with none keep their order after them. One
/// candidate is returned as it is. Each code of the client's list costs a
/// scan of the candidates' few usable codes, however long the list.
pub(crate) fn by_client_order<'c>(
    candidates: &[&'c CertifiedKey],
    usable: impl Fn(&CertifiedKey) -> Vec<u16>,
    order: crate::codec::U16List<'_>,
) -> Vec<&'c CertifiedKey> {
    let mut ranked: Vec<(usize, &CertifiedKey)> = candidates
        .iter()
        .map(|&certified| (usize::MAX, certified))
        .collect();
    if candidates.len() > 1 {
        let codes: Vec<Vec<u16>> = candidates
            .iter()
            .map(|&certified| usable(certified))
            .collect();
        for (position, code) in order.iter().enumerate() {
            for (rank, codes) in ranked.iter_mut().zip(&codes) {
                if rank.0 == usize::MAX && codes.contains(&code) {
                    rank.0 = position;
                }
            }
            if ranked.iter().all(|(position, _)| *position != usize::MAX) {
                break;
            }
        }
        ranked.sort_by_key(|(position, _)| *position);
    }
    ranked.into_iter().map(|(_, certified)| certified).collect()
}

/// The certificates a server presents: one set for each server name it
/// knows, and a default set for any other name or none.
#[derive(Debug, Default)]
struct Certificates {
    default: Vec<CertifiedKey>,
    by_name: Vec<(String, Vec<CertifiedKey>)>,
}

/// The certificates a server chose among for one ClientHello.
pub(crate) struct CertificateChoice<'c> {
    pub(crate) candidates: &'c [CertifiedKey],
    /// Whether the client's `server_name` picked them, so the server
    /// acknowledges the name (RFC 6066 §3). A server that did not use the
    /// name sends no acknowledgment, as `s_server` sends none for a name
    /// its `-servername` does not match, or with no `-servername` at all.
    pub(crate) by_name: bool,
}

/// How many tickets a server sends after a full handshake by default, as
/// OpenSSL does (SSL_CTX_set_num_tickets(3)).
const DEFAULT_TICKETS: usize = 2;
/// A ticket's lifetime by default, in seconds: OpenSSL's two hours.
const DEFAULT_TICKET_LIFETIME: u32 = 7200;
/// How many sessions a server keeps to resume by session ID or stateful
/// ticket by default.
const DEFAULT_SESSION_CACHE: usize = 1024;
/// The most 0-RTT bytes a server takes, or skips when it refuses them, by
/// default when its tickets allow fewer: OpenSSL's `recv_max_early_data`
/// (SSL_CTX_set_max_early_data(3)).
const DEFAULT_RECV_MAX_EARLY_DATA: u32 = 1 << 14;
/// How many sealed tickets the default
/// [`StrikeRegister`](crate::StrikeRegister) records.
#[cfg(feature = "std")]
const DEFAULT_STRIKES: usize = 4096;

/// How a server is set up. Build one with [`ServerConfig::builder`].
///
/// A configuration is shared by the connections it serves. To rotate the
/// ticket key, make a new one with
/// [`rotate_ticket_key`](ServerConfig::rotate_ticket_key) and give the
/// connections that follow that one.
#[derive(Clone)]
pub struct ServerConfig {
    common: Common,
    certificates: Arc<Certificates>,
    client_auth: ClientAuth,
    post_handshake_auth: ClientAuth,
    hello_retry_cookie: bool,
    num_tickets: usize,
    ticket_lifetime: u32,
    ticket_keys: Option<TicketKeys>,
    /// Whether TLS 1.3 tickets name a session in the cache, and TLS 1.2
    /// sends none.
    stateful_tickets: bool,
    max_early_data: u32,
    /// The most 0-RTT bytes taken or skipped: `None` for the larger of
    /// `max_early_data` and [`DEFAULT_RECV_MAX_EARLY_DATA`].
    recv_max_early_data: Option<u32>,
    /// Whether 0-RTT data a ticket allows is taken, or refused.
    accept_early_data: bool,
    anti_replay: Option<Arc<dyn AntiReplay>>,
    /// The keys of both versions: the TLS 1.2 PSK suites, and TLS 1.3
    /// under SHA-256.
    psks: Arc<[ExternalPsk]>,
    /// The keys of TLS 1.3 alone, each under its suite's hash, looked up
    /// before `psks`.
    tls13_psks: Arc<[ExternalPsk]>,
    psk_identity_hint: Option<Vec<u8>>,
    session_cache: Option<Arc<dyn SessionCache>>,
    /// The first bytes of every session ID and stateful ticket.
    session_id_prefix: Vec<u8>,
    prefer_psk_ke: bool,
    ocsp_stapler: Option<Arc<dyn OcspStapler>>,
    unknown_name: UnknownName,
    /// Whose order picks: `None` the library's default, the server's for
    /// the suite and the client's for the rest.
    preference: Option<bool>,
    prioritize_chacha: bool,
    /// The DER of the names a CertificateRequest lists.
    certificate_authorities: Vec<Vec<u8>>,
    resume_ephemeral: bool,
    strict: bool,
    /// Extended certificates, which replace the default set when set.
    extended: Option<Extended>,
}

/// What a server does with a client's `server_name` that names none of
/// the names it has certificates for (RFC 6066 §3), when it has some: a
/// client that sends no name is served the default certificates whatever
/// this says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnknownName {
    /// Serve the default certificates, with no alert.
    #[default]
    Serve,
    /// Serve them after a warning-level `unrecognized_name` alert in TLS
    /// 1.2, as `s_server -servername` does; TLS 1.3 has no warning alerts
    /// (§6), so there it serves them with none.
    Warn,
    /// Refuse the handshake with a fatal `unrecognized_name`, as `s_server
    /// -servername_fatal` does.
    Refuse,
}

impl ServerConfig {
    /// A builder serving `certificates`, chosen in this order by the
    /// client's `signature_algorithms`, to a client whose `server_name`
    /// names none of the sets
    /// [`certificates_for_name`](ServerConfigBuilder::certificates_for_name)
    /// adds, with the same defaults as [`ClientConfig::builder`], no client
    /// authentication, no cookie, two tickets after each full handshake
    /// and one after each resumption, each valid for two hours, and no
    /// 0-RTT data.
    ///
    /// With no certificate, in `certificates` or by name, the server
    /// needs a pre-shared key ([`psk`](ServerConfigBuilder::psk)), as
    /// `s_server -nocert` does. It serves TLS 1.3 with that key, choosing
    /// among the SHA-256 suites, its hash, and in TLS 1.2 the PSK,
    /// ECDHE_PSK, and DHE_PSK suites alone; a client that offers neither
    /// gets `handshake_failure`, as from OpenSSL's server.
    pub fn builder(certificates: Vec<CertifiedKey>) -> ServerConfigBuilder {
        ServerConfigBuilder {
            config: Self {
                common: Common::default(),
                certificates: Arc::new(Certificates::default()),
                client_auth: ClientAuth::None,
                post_handshake_auth: ClientAuth::None,
                hello_retry_cookie: false,
                unknown_name: UnknownName::Serve,
                num_tickets: DEFAULT_TICKETS,
                ticket_lifetime: DEFAULT_TICKET_LIFETIME,
                ticket_keys: None,
                stateful_tickets: false,
                max_early_data: 0,
                recv_max_early_data: None,
                accept_early_data: true,
                anti_replay: None,
                psks: Arc::new([]),
                tls13_psks: Arc::new([]),
                psk_identity_hint: None,
                session_cache: None,
                session_id_prefix: Vec::new(),
                prefer_psk_ke: false,
                ocsp_stapler: None,
                preference: None,
                prioritize_chacha: false,
                certificate_authorities: Vec::new(),
                resume_ephemeral: true,
                strict: false,
                extended: None,
            },
            certificates: Certificates {
                default: certificates,
                by_name: Vec::new(),
            },
            ticket_key: None,
            psks: Vec::new(),
            tls13_psks: Vec::new(),
            session_cache_size: DEFAULT_SESSION_CACHE,
        }
    }

    /// This configuration with `key` as its ticket key: new tickets are
    /// sealed under `key`, and tickets sealed under the key it replaces
    /// still open until the next rotation. The key before that is dropped,
    /// and wiped once no configuration holds it.
    pub fn rotate_ticket_key(&self, key: TicketKey) -> Self {
        let mut config = self.clone();
        config.ticket_keys = Some(match &self.ticket_keys {
            Some(keys) => keys.rotate(key),
            None => TicketKeys::new(key),
        });
        config
    }

    pub(crate) fn offers(&self, version: ProtocolVersion) -> bool {
        self.common.offers(version)
    }

    pub(crate) fn tls12_cipher_suites(&self) -> &[Tls12CipherSuite] {
        &self.common.tls12_cipher_suites
    }

    pub(crate) fn extended_master_secret(&self) -> bool {
        self.common.extended_master_secret
    }

    pub(crate) fn encrypt_then_mac(&self) -> bool {
        self.common.encrypt_then_mac
    }

    pub(crate) fn cipher_suites(&self) -> &[CipherSuite] {
        &self.common.cipher_suites
    }

    pub(crate) fn groups(&self) -> &[NamedGroup] {
        &self.common.groups
    }

    /// The groups in their tuples, most preferred first.
    pub(crate) fn group_tuples(&self) -> impl Iterator<Item = &[NamedGroup]> {
        self.common.group_tuples()
    }

    pub(crate) fn signature_schemes(&self) -> &[SignatureScheme] {
        &self.common.signature_schemes
    }

    /// The schemes a CertificateRequest names and a client's
    /// CertificateVerify may use.
    pub(crate) fn requested_schemes(&self) -> &[SignatureScheme] {
        self.common.client_schemes()
    }

    /// Whether the server's order picks the cipher suite; by default it
    /// does (ADR 0011).
    pub(crate) fn suite_by_server(&self) -> bool {
        self.preference.unwrap_or(true)
    }

    /// Whether the library's default order of its default suites picks
    /// (ADR 0011), the caller having chosen neither whose order nor the
    /// suites.
    pub(crate) fn default_order(&self) -> bool {
        self.preference.is_none() && self.common.cipher_suites == DEFAULT_SUITES
    }

    /// Whether the server's order picks the group and the signature
    /// scheme; by default the client's does, as OpenSSL's.
    pub(crate) fn others_by_server(&self) -> bool {
        self.preference.unwrap_or(false)
    }

    /// Whether ChaCha20-Poly1305 goes first for a client that puts it
    /// first, when the server's order picks the suite.
    pub(crate) fn prioritize_chacha(&self) -> bool {
        self.prioritize_chacha && self.suite_by_server()
    }

    /// The names a CertificateRequest lists, as DER.
    pub(crate) fn certificate_authorities(&self) -> &[Vec<u8>] {
        &self.certificate_authorities
    }

    /// Whether a TLS 1.2 session with an ephemeral key exchange is kept for
    /// resumption.
    pub(crate) fn resume_ephemeral(&self) -> bool {
        self.resume_ephemeral
    }

    /// Whether a TLS 1.2 server uses only certificate chains that the
    /// client's signature schemes and groups cover.
    pub(crate) fn strict(&self) -> bool {
        self.strict
    }

    /// The extended certificates, which replace the default set.
    pub(crate) fn extended(&self) -> Option<&Extended> {
        self.extended.as_ref()
    }

    pub(crate) fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.common.alpn_protocols
    }

    /// The certificates for a client that sent `server_name`: the set
    /// named for it, compared without regard to ASCII case, or else the
    /// default set.
    ///
    /// # Errors
    ///
    /// With no default set, [`Error::UnrecognizedName`] for a name the
    /// server does not know and [`Error::MissingExtension`] for no name
    /// (§9.2), as `s_server -servername_fatal` refuses.
    pub(crate) fn certificates_for(
        &self,
        server_name: Option<&str>,
    ) -> Result<CertificateChoice<'_>, Error> {
        self.check_name(server_name)?;
        let named = server_name.and_then(|name| {
            self.certificates
                .by_name
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
        });
        if let Some((_, candidates)) = named {
            return Ok(CertificateChoice {
                candidates,
                by_name: true,
            });
        }
        // The default set, which is empty, so no suite that needs a
        // certificate runs, on a server of pre-shared keys alone.
        if !self.certificates.default.is_empty() || self.certificates.by_name.is_empty() {
            return Ok(CertificateChoice {
                candidates: &self.certificates.default,
                by_name: false,
            });
        }
        Err(if server_name.is_some() {
            Error::UnrecognizedName
        } else {
            Error::MissingExtension
        })
    }

    /// Whether the client sent a name and the server has names, none of
    /// them the client's.
    fn name_unknown(&self, server_name: Option<&str>) -> bool {
        server_name.is_some_and(|name| {
            !self.certificates.by_name.is_empty()
                && !self
                    .certificates
                    .by_name
                    .iter()
                    .any(|(known, _)| known.eq_ignore_ascii_case(name))
        })
    }

    /// [`Error::UnrecognizedName`] for a name the server does not know,
    /// when it refuses one.
    pub(crate) fn check_name(&self, server_name: Option<&str>) -> Result<(), Error> {
        if self.unknown_name == UnknownName::Refuse && self.name_unknown(server_name) {
            return Err(Error::UnrecognizedName);
        }
        Ok(())
    }

    /// Whether a server of TLS 1.2 warns before its ServerHello that it
    /// does not know the client's name.
    pub(crate) fn warns_of_name(&self, server_name: Option<&str>) -> bool {
        self.unknown_name == UnknownName::Warn && self.name_unknown(server_name)
    }

    pub(crate) fn client_auth(&self) -> &ClientAuth {
        &self.client_auth
    }

    pub(crate) fn post_handshake_auth(&self) -> &ClientAuth {
        &self.post_handshake_auth
    }

    pub(crate) fn hello_retry_cookie(&self) -> bool {
        self.hello_retry_cookie
    }

    pub(crate) fn key_log(&self) -> Option<&dyn KeyLog> {
        self.common.key_log.as_deref()
    }

    pub(crate) fn message_callback(&self) -> Option<&dyn MessageCallback> {
        self.common.message_callback.as_deref()
    }

    pub(crate) fn psk_ke(&self) -> bool {
        self.common.psk_ke
    }

    /// Whether the server takes `psk_ke` over `psk_dhe_ke`.
    pub(crate) fn prefer_psk_ke(&self) -> bool {
        self.common.psk_ke && self.prefer_psk_ke
    }

    /// Whether the server holds a certificate, by default or by name.
    pub(crate) fn certified(&self) -> bool {
        !self.certificates.default.is_empty() || !self.certificates.by_name.is_empty()
    }

    pub(crate) fn record_size_limit(&self) -> Option<u16> {
        self.common.record_size_limit
    }

    pub(crate) fn writer_settings(&self) -> (usize, Padding) {
        self.common.writer_settings()
    }

    /// The ticket keys TLS 1.2 seals its tickets under, which it issues
    /// only for a ticket extension
    /// [`tls12_tickets`](ServerConfig::tls12_tickets) reads, whatever
    /// `num_tickets` says: as OpenSSL's, that count is TLS 1.3's.
    pub(crate) fn ticket_keys(&self) -> Option<&TicketKeys> {
        self.ticket_keys.as_ref()
    }

    /// Where the server's TLS 1.3 tickets come from, when it sends any:
    /// its ticket keys, or with stateful tickets its session cache, without
    /// which it sends none, as OpenSSL's server sends none under
    /// `SSL_OP_NO_TICKET` with its cache off.
    pub(crate) fn ticket_issuer(&self) -> Option<TicketIssuer<'_>> {
        if self.num_tickets == 0 {
            return None;
        }
        if self.stateful_tickets {
            return self.session_cache().map(TicketIssuer::Stateful);
        }
        self.ticket_keys.as_ref().map(TicketIssuer::Sealed)
    }

    /// Whether the server takes TLS 1.2 tickets: it has ticket keys and
    /// its tickets are not stateful.
    pub(crate) fn tls12_tickets(&self) -> bool {
        self.ticket_keys.is_some() && !self.stateful_tickets
    }

    /// How many sessions the server keeps in its session cache, to resume
    /// by session ID or stateful ticket, as OpenSSL's
    /// `SSL_CTX_sess_number` counts them for `s_server`'s `items in the
    /// session cache`; 0 without a cache.
    pub fn session_cache_len(&self) -> usize {
        self.session_cache().map_or(0, SessionCache::len)
    }

    /// How many sessions clients offered that the session cache held past
    /// their lifetime, and dropped, as OpenSSL's `SSL_CTX_sess_timeouts`
    /// counts them for `s_server`'s `session cache timeouts`; 0 without a
    /// cache.
    pub fn session_cache_timeouts(&self) -> usize {
        self.session_cache().map_or(0, SessionCache::timeouts)
    }

    /// How many sessions the session cache pushed out to make room for new
    /// ones, as OpenSSL's `SSL_CTX_sess_cache_full` counts them for
    /// `s_server`'s `cache full overflows`; 0 without a cache.
    pub fn session_cache_overflows(&self) -> usize {
        self.session_cache().map_or(0, SessionCache::overflows)
    }

    /// The first bytes of every session ID and stateful ticket.
    pub(crate) fn session_id_prefix(&self) -> &[u8] {
        &self.session_id_prefix
    }

    /// The ticket keys, to open a ticket a client offers, whether or not
    /// the server sends new ones.
    pub(crate) fn ticket_openers(&self) -> Option<&TicketKeys> {
        self.ticket_keys.as_ref()
    }

    pub(crate) fn num_tickets(&self) -> usize {
        self.num_tickets
    }

    pub(crate) fn ticket_lifetime(&self) -> u32 {
        self.ticket_lifetime
    }

    pub(crate) fn max_early_data(&self) -> u32 {
        self.max_early_data
    }

    /// The most 0-RTT bytes the server takes, whatever a ticket allows, and
    /// the most it skips when it refuses them.
    pub(crate) fn recv_max_early_data(&self) -> u32 {
        self.recv_max_early_data
            .unwrap_or_else(|| self.max_early_data.max(DEFAULT_RECV_MAX_EARLY_DATA))
    }

    /// Whether the server takes the 0-RTT data its tickets allow.
    pub(crate) fn takes_early_data(&self) -> bool {
        self.accept_early_data && self.max_early_data > 0
    }

    pub(crate) fn anti_replay(&self) -> Option<&dyn AntiReplay> {
        self.anti_replay.as_deref()
    }

    /// Whether the server takes the TLS 1.2 pre-shared-key suites: it has
    /// a key of both versions.
    pub(crate) fn has_psk(&self) -> bool {
        !self.psks.is_empty()
    }

    /// The key a TLS 1.3 server holds under `identity`: TLS 1.3's own
    /// first, as OpenSSL's server takes a `-psk_session` key over a `-psk`
    /// one.
    pub(crate) fn tls13_psk_for(&self, identity: &[u8]) -> Option<&ExternalPsk> {
        self.tls13_psks
            .iter()
            .chain(self.psks.iter())
            .find(|psk| psk.identity() == identity)
    }

    /// Whether a server without a certificate puts the SHA-256 suites first
    /// in TLS 1.3, for the keys of both versions, whose hash it is there:
    /// OpenSSL's does with `-psk`, and not with `-psk_session` alone.
    pub(crate) fn prefers_sha256(&self) -> bool {
        !self.certified() && self.has_psk()
    }

    /// The length of the random key that stands in for an identity the
    /// server does not have: its first key's (32 with none, when no PSK
    /// suite runs anyway).
    pub(crate) fn stand_in_psk_len(&self) -> usize {
        self.psks.first().map_or(32, |psk| psk.key().len())
    }

    /// The pre-shared key under `identity`, if the server has one.
    pub(crate) fn psk_for(&self, identity: &[u8]) -> Option<&ExternalPsk> {
        self.psks.iter().find(|psk| psk.identity() == identity)
    }

    pub(crate) fn psk_identity_hint(&self) -> Option<&[u8]> {
        self.psk_identity_hint.as_deref()
    }

    /// The cache of TLS 1.2 sessions the server resumes by session ID.
    pub(crate) fn session_cache(&self) -> Option<&dyn SessionCache> {
        self.session_cache.as_deref()
    }

    /// The OCSP responses to staple to `chain` for a client that asked:
    /// the stapler's, each that fits its certificate; none without a
    /// stapler.
    pub(crate) fn ocsp_responses(
        &self,
        chain: &[Certificate],
        version: ProtocolVersion,
    ) -> Vec<Option<Vec<u8>>> {
        let Some(stapler) = &self.ocsp_stapler else {
            return Vec::new();
        };
        let mut responses = stapler.ocsp_responses(chain, version);
        for (index, response) in responses.iter_mut().enumerate() {
            if response
                .as_deref()
                .is_some_and(|der| !ocsp_response_fits(der, chain, index))
            {
                *response = None;
            }
        }
        responses
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("common", &self.common)
            .field("certificates", &self.certificates)
            .field("client_auth", &self.client_auth)
            .field("post_handshake_auth", &self.post_handshake_auth)
            .field("hello_retry_cookie", &self.hello_retry_cookie)
            .field("unknown_name", &self.unknown_name)
            .field("num_tickets", &self.num_tickets)
            .field("ticket_lifetime", &self.ticket_lifetime)
            .field("ticket_keys", &self.ticket_keys)
            .field("stateful_tickets", &self.stateful_tickets)
            .field("max_early_data", &self.max_early_data)
            .field("recv_max_early_data", &self.recv_max_early_data)
            .field("accept_early_data", &self.accept_early_data)
            .field("anti_replay", &self.anti_replay.is_some())
            .field("psks", &self.psks)
            .field("tls13_psks", &self.tls13_psks)
            .field("psk_identity_hint", &self.psk_identity_hint)
            .field("session_cache", &self.session_cache.is_some())
            .field("session_id_prefix", &self.session_id_prefix)
            .field("ocsp_stapler", &self.ocsp_stapler.is_some())
            .field("preference", &self.preference)
            .field("prioritize_chacha", &self.prioritize_chacha)
            .field(
                "certificate_authorities",
                &self.certificate_authorities.len(),
            )
            .field("resume_ephemeral", &self.resume_ephemeral)
            .field("strict", &self.strict)
            .finish()
    }
}

/// Builds a [`ServerConfig`].
#[derive(Debug)]
pub struct ServerConfigBuilder {
    config: ServerConfig,
    certificates: Certificates,
    ticket_key: Option<TicketKey>,
    psks: Vec<ExternalPsk>,
    tls13_psks: Vec<ExternalPsk>,
    session_cache_size: usize,
}

impl ServerConfigBuilder {
    /// The versions to offer (client) or take (server), as OpenSSL's
    /// minimum and maximum protocol versions allow them: TLS 1.3 and TLS
    /// 1.2 unless set. A server takes the highest the client offers too
    /// (RFC 9846 §4.3.1).
    pub fn protocol_versions(mut self, versions: &[ProtocolVersion]) -> Self {
        self.config.common.versions = versions.to_vec();
        self
    }

    /// The TLS 1.2 cipher suites to accept, in preference order:
    /// [`Tls12CipherSuite::DEFAULT`] unless set, OpenSSL 4.1.1's DEFAULT
    /// list with the ChaCha20-Poly1305 suites first. The server picks the
    /// first of these that the client offers and the server can run, where
    /// OpenSSL's follows the client's order unless told otherwise
    /// (SSL_CTX_set_options(3), `SSL_OP_CIPHER_SERVER_PREFERENCE`).
    pub fn tls12_cipher_suites(mut self, suites: &[Tls12CipherSuite]) -> Self {
        self.config.common.tls12_cipher_suites = suites.to_vec();
        self
    }

    /// Whether to offer (client) or answer (server) the extended master
    /// secret of TLS 1.2 (RFC 7627); on unless set. A handshake whose peer
    /// does not offer it goes on with the standard master secret, as
    /// OpenSSL's does (RFC 7627 §5.2).
    pub fn extended_master_secret(mut self, on: bool) -> Self {
        self.config.common.extended_master_secret = on;
        self
    }

    /// Whether to offer (client) or answer (server) encrypt-then-MAC for
    /// TLS 1.2's CBC suites (RFC 7366); on unless set.
    pub fn encrypt_then_mac(mut self, on: bool) -> Self {
        self.config.common.encrypt_then_mac = on;
        self
    }

    /// The TLS 1.3 cipher suites to accept, in preference order:
    /// ChaCha20-Poly1305, AES-256-GCM, and AES-128-GCM unless set. The
    /// server picks the first of these that the client offers, where
    /// OpenSSL's follows the client's order unless told otherwise.
    pub fn cipher_suites(mut self, suites: &[CipherSuite]) -> Self {
        self.config.common.cipher_suites = suites.to_vec();
        self
    }

    /// The groups to accept, as one tuple of comparable strength
    /// ([`group_tuples`](Self::group_tuples) says how a server picks among
    /// them): the client's first share among them, or with none a
    /// HelloRetryRequest for the client's first listed one, as from
    /// OpenSSL's `-groups` without `/`. The FFDHE groups among them serve
    /// TLS 1.3 and TLS 1.2's DHE and DHE_PSK suites alike: a client that
    /// lists FFDHE groups gets the first of them that is here for DHE, or
    /// no DHE suite when none is (RFC 7919 §4), and a client that lists
    /// none gets the first FFDHE group here.
    pub fn groups(mut self, groups: &[NamedGroup]) -> Self {
        self.config.common.set_groups(groups);
        self
    }

    /// The groups to accept, as tuples of comparable strength, most
    /// preferred first, as OpenSSL's `-groups` separates them with `/`. A
    /// server answers a ClientHello from the first tuple that holds a
    /// group the client lists: with the client's first share in that
    /// tuple, or, when it sent none there, a HelloRetryRequest for the
    /// client's first listed group in it (SSL_CTX_set1_groups_list(3)), so
    /// a share in a weaker tuple never wins over a stronger group the
    /// client lists. By default: X25519MLKEM768, SecP256r1MLKEM768 and
    /// SecP384r1MLKEM1024 / x25519 and secp256r1 / x448, secp384r1 and
    /// secp521r1 / ffdhe2048 and ffdhe3072. TLS 1.2 takes the groups in
    /// the same order. An empty tuple, or a group in two, fails
    /// [`build`](Self::build).
    pub fn group_tuples(mut self, tuples: &[&[NamedGroup]]) -> Self {
        let common = &mut self.config.common;
        common.groups = tuples.concat();
        common.tuple_ends = tuples
            .iter()
            .scan(0, |end, tuple| {
                *end += tuple.len();
                Some(*end)
            })
            .collect();
        self
    }

    /// The signature schemes to sign with and, unless
    /// [`client_signature_schemes`](ServerConfigBuilder::client_signature_schemes)
    /// says otherwise, to ask a client certificate to use.
    pub fn signature_schemes(mut self, schemes: &[SignatureScheme]) -> Self {
        self.config.common.signature_schemes = schemes.to_vec();
        self
    }

    /// The signature schemes a CertificateRequest names, which a client's
    /// CertificateVerify must use, as `s_server -client_sigalgs` sets
    /// them; in TLS 1.2 they set the certificate types it asks for too.
    pub fn client_signature_schemes(mut self, schemes: &[SignatureScheme]) -> Self {
        self.config.common.client_signature_schemes = Some(schemes.to_vec());
        self
    }

    /// Whose order of preference picks what both sides take: with `true`
    /// the server's picks the cipher suite, the group and the signature
    /// scheme, as `s_server -serverpref` makes it; with `false` the
    /// client's picks all three, as OpenSSL's server does by default. By
    /// default the server's order picks the suite, ChaCha20-Poly1305 first,
    /// as AES-GCM without AES-NI is slow here (ADR 0011), and the client's
    /// the group and the scheme.
    pub fn server_preference(mut self, on: bool) -> Self {
        self.config.preference = Some(on);
        self
    }

    /// Whether a client whose first suite is a ChaCha20-Poly1305 one gets
    /// one, when the server's order picks the suite, as `s_server
    /// -prioritize_chacha` asks (a client that puts ChaCha20 first likely
    /// has no AES hardware).
    pub fn prioritize_chacha(mut self, on: bool) -> Self {
        self.config.prioritize_chacha = on;
        self
    }

    /// The certificate authorities a CertificateRequest names, by their
    /// subjects (RFC 9846 §4.2.4, RFC 5246 §7.4.4), as `s_server` names
    /// those of its `-CAfile` unless `-no_ca_names`; none by default.
    pub fn certificate_authorities(mut self, authorities: &[Certificate]) -> Self {
        self.config.certificate_authorities = authorities
            .iter()
            .map(|authority| authority.subject().to_der())
            .collect();
        self
    }

    /// Whether a TLS 1.2 session whose key exchange is ephemeral (ECDHE,
    /// DHE, ECDHE_PSK, DHE_PSK) may be resumed: with `false` the server
    /// issues it no ticket and caches it under no session ID, as `s_server
    /// -no_resume_ephemeral` does. On by default.
    pub fn resume_ephemeral(mut self, on: bool) -> Self {
        self.config.resume_ephemeral = on;
        self
    }

    /// Whether a TLS 1.2 server serves only a certificate chain whose
    /// every signature uses a scheme the client's `signature_algorithms`
    /// lists and whose authorities' curves its `supported_groups` lists,
    /// as `s_server -strict` does; otherwise it fails the handshake. TLS
    /// 1.3 is not affected, as in the oracle.
    pub fn strict(mut self, on: bool) -> Self {
        self.config.strict = on;
        self
    }

    /// Extended certificates, as `s_server -xcert` gives them: when a full
    /// handshake needs a certificate, each is checked against the client's
    /// offer ([`ChainCheck`](crate::ChainCheck)), with every flag counting
    /// under [`strict`](ServerConfigBuilder::strict), and the check
    /// reported to `checks`, in order; those found valid replace the
    /// default certificates for the choice, and with none valid the
    /// handshake fails with `handshake_failure`.
    pub fn extended_certificates(
        mut self,
        certificates: Vec<ExtendedCertificate>,
        checks: Arc<dyn ChainChecks>,
    ) -> Self {
        self.config.extended = Some(Extended {
            certificates: certificates.into(),
            checks,
        });
        self
    }

    /// The ALPN protocols to accept, in preference order.
    pub fn alpn_protocols(mut self, protocols: &[&[u8]]) -> Self {
        self.config.common.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
        self
    }

    /// The certificates to present to a client whose `server_name` is
    /// `name`, compared without regard to ASCII case, chosen in this order
    /// by its `signature_algorithms`, as `s_server -servername name -cert2`
    /// does. The server acknowledges the name in its EncryptedExtensions.
    ///
    /// A client that names no known set gets the certificates
    /// [`ServerConfig::builder`] was given; with none there, it is refused
    /// with `unrecognized_name`, or with `missing_extension` when it sent
    /// no name.
    pub fn certificates_for_name(mut self, name: &str, certificates: Vec<CertifiedKey>) -> Self {
        self.certificates
            .by_name
            .push((String::from(name), certificates));
        self
    }

    /// Whether to ask for a client certificate.
    pub fn client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.config.client_auth = client_auth;
        self
    }

    /// Whether the server may ask for a client certificate after the
    /// handshake, with
    /// [`Connection::request_client_certificate`](crate::Connection::request_client_certificate),
    /// and how it checks the one it gets: as for
    /// [`client_auth`](ServerConfigBuilder::client_auth), with the same
    /// verifier rules.
    pub fn post_handshake_auth(mut self, client_auth: ClientAuth) -> Self {
        self.config.post_handshake_auth = client_auth;
        self
    }

    /// What the server does with a client's name that none of the names
    /// of [`certificates_for_name`](ServerConfigBuilder::certificates_for_name)
    /// matches: by default it serves its default certificates.
    pub fn unknown_name(mut self, unknown_name: UnknownName) -> Self {
        self.config.unknown_name = unknown_name;
        self
    }

    /// Whether every handshake starts with a HelloRetryRequest that
    /// carries a cookie, which the second ClientHello must echo (§4.3.2),
    /// as `s_server -stateless` does.
    pub fn hello_retry_cookie(mut self, on: bool) -> Self {
        self.config.hello_retry_cookie = on;
        self
    }

    /// Where the OCSP responses to staple come from, for clients that ask
    /// with `status_request` (RFC 6066 §8), as `s_server -status` and
    /// `-status_file` give them; none unless set, and the server then
    /// staples nothing.
    pub fn ocsp_stapler(mut self, stapler: Arc<dyn OcspStapler>) -> Self {
        self.config.ocsp_stapler = Some(stapler);
        self
    }

    /// Where to log each connection's secrets.
    pub fn key_log(mut self, key_log: Arc<dyn KeyLog>) -> Self {
        self.config.common.key_log = Some(key_log);
        self
    }

    /// Where to report each record header, inner content type, and
    /// message the connections send and receive, as OpenSSL's message
    /// callback reports them (SSL_CTX_set_msg_callback(3)).
    pub fn message_callback(mut self, callback: Arc<dyn MessageCallback>) -> Self {
        self.config.common.message_callback = Some(callback);
        self
    }

    /// How many TLS 1.3 NewSessionTickets to send after a full handshake
    /// and after each post-handshake authentication; 0 sends none. After a
    /// resumption the server sends at most one, as OpenSSL does. 2 unless
    /// set. TLS 1.2 issues its ticket whatever this says, as OpenSSL's
    /// does (SSL_CTX_set_num_tickets(3)). A client that sends no `psk_key_exchange_modes`, or none the
    /// server would accept, gets no ticket (§4.3.9).
    pub fn num_tickets(mut self, count: usize) -> Self {
        self.config.num_tickets = count;
        self
    }

    /// How long, in seconds, a ticket may be used: its `ticket_lifetime`,
    /// at most 604,800 (seven days, §4.7.1). 7,200 unless set. A ticket
    /// offered after its lifetime is passed over, and the handshake is a
    /// full one.
    pub fn ticket_lifetime(mut self, seconds: u32) -> Self {
        self.config.ticket_lifetime = seconds;
        self
    }

    /// The key to seal tickets with. With the `std` feature a server built
    /// without one draws a key from the operating system's generator when
    /// it builds; without `std` it sends no tickets and resumes no session
    /// until it has one.
    pub fn ticket_key(mut self, key: TicketKey) -> Self {
        self.ticket_key = Some(key);
        self
    }

    /// The most 0-RTT bytes a ticket allows a client to send, and that the
    /// server takes, whatever an older ticket allows, and at most
    /// [`recv_max_early_data`](ServerConfigBuilder::recv_max_early_data);
    /// 0, the default, takes none and sends tickets that do not allow it,
    /// as OpenSSL's default does. A server that takes 0-RTT data resumes
    /// each ticket once, as OpenSSL's does with anti-replay on
    /// ([`anti_replay`](ServerConfigBuilder::anti_replay)).
    pub fn max_early_data(mut self, bytes: u32) -> Self {
        self.config.max_early_data = bytes;
        self
    }

    /// The most 0-RTT bytes the server takes, whatever a ticket allows,
    /// and the most it skips when it refuses them, as OpenSSL's
    /// `recv_max_early_data` (SSL_CTX_set_max_early_data(3)) and `s_server
    /// -recv_max_early_data` limit them; past it the handshake fails with
    /// `unexpected_message`. Data taken is counted as RFC 9846 §4.6.1
    /// counts it; a record skipped counts its length less a 16-byte tag,
    /// and 104 bytes more are skipped, as OpenSSL's server does, for the
    /// padding and content types it cannot see; 0 skips none. Unless set,
    /// the larger of [`max_early_data`](ServerConfigBuilder::max_early_data)
    /// and 16,384, OpenSSL's default.
    pub fn recv_max_early_data(mut self, bytes: u32) -> Self {
        self.config.recv_max_early_data = Some(bytes);
        self
    }

    /// Whether the server takes the 0-RTT data its tickets allow; on unless
    /// set. Off, its tickets still allow
    /// [`max_early_data`](ServerConfigBuilder::max_early_data) bytes, and
    /// it refuses and skips the data a client sends, as `s_server
    /// -max_early_data N` does without `-early_data`.
    pub fn accept_early_data(mut self, on: bool) -> Self {
        self.config.accept_early_data = on;
        self
    }

    /// Whether the server's tickets are stateful, as OpenSSL's are under
    /// `SSL_OP_NO_TICKET` (SSL_CTX_set_options(3)) and `s_server
    /// -no_ticket`: each TLS 1.3 ticket is a random 32-byte ID, after the
    /// [`session_id_prefix`](ServerConfigBuilder::session_id_prefix), of a
    /// session the server keeps in its session cache, and reveals nothing
    /// else; a TLS 1.2 server sends no ticket, takes none, and resumes by
    /// session ID alone. A server whose cache keeps no session
    /// ([`session_cache_size`](ServerConfigBuilder::session_cache_size) 0)
    /// then sends no TLS 1.3 ticket at all. A ticket another server issued,
    /// or one whose session has left the cache, gives a full handshake.
    /// Off unless set.
    pub fn stateful_tickets(mut self, on: bool) -> Self {
        self.config.stateful_tickets = on;
        self
    }

    /// How a server that takes 0-RTT data makes sure it resumes each sealed
    /// ticket once, so that it accepts no ClientHello's 0-RTT data twice
    /// (§8); a stateful ticket's session leaves the cache as it is used.
    /// With the `std` feature a server that takes 0-RTT data and has none
    /// gets a [`StrikeRegister`](crate::StrikeRegister) of 4,096 records.
    pub fn anti_replay(mut self, anti_replay: Arc<dyn AntiReplay>) -> Self {
        self.config.anti_replay = Some(anti_replay);
        self
    }

    /// Whether to resume a client that offers `psk_ke` without a fresh
    /// key exchange (§4.3.9), when it does not also offer `psk_dhe_ke`, as
    /// `s_server -allow_no_dhe_kex` does; with a ticket or an external
    /// pre-shared key.
    ///
    /// This gives up forward secrecy for such sessions, as
    /// [`ClientConfigBuilder::psk_ke`] says, and the post-quantum key
    /// exchange of the session the ticket came from. Off unless set.
    pub fn psk_ke(mut self, on: bool) -> Self {
        self.config.common.psk_ke = on;
        self
    }

    /// Whether to take `psk_ke` over `psk_dhe_ke` from a client that
    /// offers both, as `s_server -prefer_no_dhe_kex` does; only with
    /// [`psk_ke`](ServerConfigBuilder::psk_ke) on, else it does nothing.
    /// Off unless set.
    pub fn prefer_psk_ke(mut self, on: bool) -> Self {
        self.config.prefer_psk_ke = on;
        self
    }

    /// The `record_size_limit` to answer a client's with (RFC 8449): the
    /// most bytes of `TLSInnerPlaintext` the server takes in a protected
    /// record, from 64 to 2^14 + 1. A server always answers a client that
    /// sends the extension, with 2^14 + 1 unless set, and holds its records
    /// to the client's limit.
    pub fn record_size_limit(mut self, limit: u16) -> Self {
        self.config.common.record_size_limit = Some(limit);
        self
    }

    /// The most content the server puts in one record it sends, its
    /// ServerHello included, from 512 to 2^14 (2^14 by default), as
    /// `s_server -max_send_frag` sets. A client's `max_fragment_length`
    /// lowers it further for that connection.
    pub fn max_send_fragment(mut self, len: u16) -> Self {
        self.config.common.max_send_fragment = len;
        self
    }

    /// TLS 1.3's record padding, as
    /// [`ClientConfigBuilder::record_padding`] describes, as `s_server
    /// -record_padding` pads.
    pub fn record_padding(mut self, application: u16, handshake: u16) -> Self {
        self.config.common.padding = Padding {
            application,
            handshake,
        };
        self
    }

    /// A pre-shared key the server takes in the TLS 1.2 PSK, ECDHE_PSK, and
    /// RSA_PSK suites (RFC 4279), which it chooses only with one; each call
    /// adds one, under its own identity. A client that names an identity
    /// the server does not have goes on as if its key were wrong, and its
    /// Finished fails (RFC 4279 §2), so whether an identity exists does not
    /// show. `s_server -psk KEY` takes any identity, warning when it is not
    /// `-psk_identity`'s; give that identity here.
    ///
    /// In TLS 1.3 the server takes the first identity among the client's
    /// that it holds a key or a ticket for, when the suite it chose has
    /// the key's hash, SHA-256, and checks its binder (§4.3.11): a wrong
    /// key is `decrypt_error`. An identity it holds no key for is passed
    /// over, and a server with a certificate goes on with a full
    /// handshake, as from a ticket it cannot open; a server without one
    /// treats the first identity as a wrong key, so that it too answers
    /// `decrypt_error`, as OpenSSL 4.1.1's does.
    pub fn psk(mut self, psk: ExternalPsk) -> Self {
        self.psks.push(psk);
        self
    }

    /// A pre-shared key the server takes in TLS 1.3 alone, under its
    /// suite's hash ([`ExternalPsk::with_suite`]), as `s_server
    /// -psk_session` takes a session file's key: looked up before the keys
    /// of [`psk`](ServerConfigBuilder::psk), and taken as they are, with
    /// any suite of its hash the server picks. Each call adds one, under
    /// its own identity.
    pub fn tls13_psk(mut self, psk: ExternalPsk) -> Self {
        self.tls13_psks.push(psk);
        self
    }

    /// The PSK identity hint the server sends in a pre-shared-key suite's
    /// ServerKeyExchange (RFC 4279 §2), as `s_server -psk_hint` does; none
    /// unless set, and then PSK and RSA_PSK send no ServerKeyExchange.
    pub fn psk_identity_hint(mut self, hint: &[u8]) -> Self {
        self.config.psk_identity_hint = Some(hint.to_vec());
        self
    }

    /// How many sessions the server keeps to resume by ID: TLS 1.2 ones by
    /// session ID (RFC 5246 §7.4.1.2), for clients that do not take
    /// tickets, and with [`stateful_tickets`](ServerConfigBuilder::stateful_tickets)
    /// the TLS 1.3 ones its tickets name. At most this many, each about 200
    /// bytes and the client's certificate chain, the oldest pushed out when
    /// a new one comes, each dropped once its ticket lifetime has passed.
    /// 1,024 unless set; 0 keeps none, as `s_server -no_cache` does. Only a
    /// TLS 1.2 session with the extended master secret is kept (RFC 7627
    /// §5.3). Without the `std` feature the server keeps none.
    pub fn session_cache_size(mut self, sessions: usize) -> Self {
        self.session_cache_size = sessions;
        self
    }

    /// The first bytes of every session ID the server makes and of every
    /// stateful ticket, at most 32 of them, the rest random, as `s_server
    /// -id_prefix` makes them. A new ID the cache already holds is drawn
    /// again, a few times; then the handshake fails with `internal_error`
    /// ([`Error::SessionIdUnavailable`]), as a prefix of 32 bytes makes it
    /// fail once one session is kept. None unless set.
    pub fn session_id_prefix(mut self, prefix: &[u8]) -> Self {
        self.config.session_id_prefix = prefix.to_vec();
        self
    }

    /// The configuration.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for no certificates, an empty set or an
    /// empty, non-ASCII, or repeated name among the named ones, a ticket
    /// lifetime over seven days, certificate authorities whose names a
    /// CertificateRequest cannot hold (in TLS 1.3, beside the signature
    /// schemes it names), 0-RTT data without an anti-replay record
    /// (without `std`), or as for [`ClientConfigBuilder::build`];
    /// [`Error::Random`] when the operating system's generator fails to
    /// make a ticket key.
    pub fn build(self) -> Result<ServerConfig, Error> {
        let Self {
            mut config,
            certificates,
            ticket_key,
            psks,
            tls13_psks,
            session_cache_size,
        } = self;
        config.common.check()?;
        let distinct = |keys: &[ExternalPsk]| {
            keys.iter().enumerate().all(|(index, psk)| {
                !keys[..index]
                    .iter()
                    .any(|other| other.identity() == psk.identity())
            })
        };
        let psks_ok = distinct(&psks) && distinct(&tls13_psks);
        let has_psk = !psks.is_empty() || !tls13_psks.is_empty();
        if !psks_ok
            || config
                .psk_identity_hint
                .as_ref()
                .is_some_and(|hint| hint.len() > 0xffff)
        {
            return Err(Error::InvalidConfig);
        }
        config.psks = psks.into();
        config.tls13_psks = tls13_psks.into();
        config.session_cache = default_session_cache(session_cache_size);
        let names_ok = certificates
            .by_name
            .iter()
            .enumerate()
            .all(|(index, (name, set))| {
                !name.is_empty()
                    && name.is_ascii()
                    && !set.is_empty()
                    && !certificates.by_name[..index]
                        .iter()
                        .any(|(other, _)| other.eq_ignore_ascii_case(name))
            });
        let certified = !certificates.default.is_empty()
            || !certificates.by_name.is_empty()
            || config.extended.is_some();
        if !names_ok
            || !(certified || has_psk)
            || config.common.versions.is_empty()
            || config.ticket_lifetime > MAX_TICKET_LIFETIME
            || !request_authorities_fit(
                &config.certificate_authorities,
                config.common.versions.contains(&ProtocolVersion::Tls13),
                config.requested_schemes().len(),
            )
        {
            return Err(Error::InvalidConfig);
        }
        config.certificates = Arc::new(certificates);
        let ticket_key = match ticket_key {
            Some(key) => Some(key),
            None => default_ticket_key()?,
        };
        config.ticket_keys = ticket_key.map(TicketKeys::new);
        if config.takes_early_data() && config.anti_replay.is_none() {
            config.anti_replay = Some(default_anti_replay()?);
        }
        Ok(config)
    }
}

/// A ticket key from the operating system's generator, for a server that
/// was given no key.
#[cfg(feature = "std")]
fn default_ticket_key() -> Result<Option<TicketKey>, Error> {
    TicketKey::generate(&mut oxi_ssl_rand::SystemRng).map(Some)
}

#[cfg(not(feature = "std"))]
fn default_ticket_key() -> Result<Option<TicketKey>, Error> {
    Ok(None)
}

#[cfg(feature = "std")]
fn default_session_cache(sessions: usize) -> Option<Arc<dyn SessionCache>> {
    (sessions > 0).then(|| {
        Arc::new(crate::resumption::MemorySessionCache::new(sessions)) as Arc<dyn SessionCache>
    })
}

#[cfg(not(feature = "std"))]
fn default_session_cache(_sessions: usize) -> Option<Arc<dyn SessionCache>> {
    None
}

#[cfg(feature = "std")]
fn default_anti_replay() -> Result<Arc<dyn AntiReplay>, Error> {
    Ok(Arc::new(crate::StrikeRegister::new(DEFAULT_STRIKES)))
}

#[cfg(not(feature = "std"))]
fn default_anti_replay() -> Result<Arc<dyn AntiReplay>, Error> {
    Err(Error::InvalidConfig)
}

/// A boxed generator, as a connection holds it.
pub(crate) type BoxedRng = Box<dyn oxi_ssl_rand::Rng + Send>;
