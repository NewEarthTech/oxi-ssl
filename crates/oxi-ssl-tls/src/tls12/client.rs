//! The client's TLS 1.2 handshake (RFC 5246 §7.3, RFC 8422) as a state
//! machine whose states are types, entered when a server answers the
//! ClientHello with a TLS 1.2 ServerHello.
//!
//! ```text
//! ServerHello → WaitCertificate ─Certificate→ WaitServerKeyExchange
//!   WaitServerKeyExchange ─ServerKeyExchange→ WaitRequestOrDone
//!   WaitRequestOrDone ─CertificateRequest→ WaitServerHelloDone
//!   WaitRequestOrDone, WaitServerHelloDone ─ServerHelloDone→ WaitChangeCipherSpec,
//!       after [Certificate,] ClientKeyExchange, [CertificateVerify,] ChangeCipherSpec, Finished
//!   WaitChangeCipherSpec ─ChangeCipherSpec→ WaitFinished
//!   WaitFinished ─Finished→ connected
//! ```
//!
//! Each state takes only its own message, so none can be skipped or
//! reordered; a HelloRequest is passed over during the handshake (RFC 5246
//! §7.4.1.1). The transcript is every handshake message so far, kept whole:
//! a CertificateVerify signs it under the scheme's own digest.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_x509::Certificate;
use zeroize::Zeroize;

use crate::connection::{Context, Phase};
use crate::extension::{
    ALPN, EC_POINT_FORMATS, ENCRYPT_THEN_MAC, EXTENDED_MASTER_SECRET, RECORD_SIZE_LIMIT,
    RENEGOTIATION_INFO, SERVER_NAME, read_empty, read_protocols, read_record_size_limit,
};
use crate::group;
use crate::message::{
    DOWNGRADE_SENTINELS, ServerHello, encode_certificate_verify, encode_finished, kind,
};
use crate::tls12::Traffic12;
use crate::tls12::message::{
    CertificateRequest12, ServerKeyExchange, decode_certificate, encode_certificate,
    encode_client_key_exchange, offers_uncompressed, read_renegotiation_info,
};
use crate::tls12::prf::{FinishedLabel, MasterSecret};
use crate::tls12::record::{Opener12, Sealer12};
use crate::tls12::suite::Tls12Authentication;
use crate::{
    ClientConfig, EarlyData, Error, GroupKind, NamedGroup, ProtocolVersion, SignatureScheme,
    Tls12CipherSuite, TranscriptHash,
};

/// What the ClientHello offered, which a TLS 1.2 ServerHello is checked
/// against.
pub(crate) struct Offer {
    pub(crate) config: Arc<ClientConfig>,
    pub(crate) random: [u8; 32],
    pub(crate) session_id: Vec<u8>,
    /// The types of the extensions the ClientHello carried.
    pub(crate) extensions: Vec<u16>,
    /// The ClientHello, which starts the transcript.
    pub(crate) client_hello: Vec<u8>,
}

/// Takes a TLS 1.2 ServerHello: the version, the downgrade sentinel, the
/// suite, and the extensions the ClientHello offered.
pub(crate) fn server_hello(
    offer: Offer,
    hello: &ServerHello<'_>,
    encoded: &[u8],
    cx: &mut Context<'_>,
) -> Result<Phase, Error> {
    let config = offer.config;
    // A client that offered TLS 1.3 refuses a TLS 1.3 server's answer for
    // TLS 1.2 or below, which only an attacker who removed TLS 1.3 from the
    // ClientHello makes: either sentinel (RFC 9846 §4.2.3).
    let tail = &hello.random[24..];
    if config.offers(ProtocolVersion::Tls13)
        && DOWNGRADE_SENTINELS.iter().any(|sentinel| sentinel == tail)
    {
        return Err(Error::Downgrade);
    }
    // A client that sent 0-RTT data refuses any version below TLS 1.3
    // (RFC 9846 Appendix D.3).
    if hello.legacy_version != crate::extension::TLS12
        || !config.offers(ProtocolVersion::Tls12)
        || cx.session.early_data == EarlyData::Offered
    {
        return Err(Error::NoCommonVersion);
    }
    if hello.compression_method != 0 {
        return Err(Error::InvalidLegacyField);
    }
    // A server that echoes the session id resumes it, and this client
    // offered no session to resume.
    if !hello.session_id_echo.is_empty() && hello.session_id_echo == offer.session_id {
        return Err(Error::IllegalParameter);
    }
    let suite = Tls12CipherSuite::from_code(hello.cipher_suite)
        .filter(|suite| config.tls12_cipher_suites().contains(suite))
        .ok_or(Error::UnofferedCipherSuite)?;
    let extensions = hello.extensions.clone().unwrap_or_default();
    extensions.check_offered(&offer.extensions, &[])?;
    // Secure renegotiation (RFC 5746 §3.4): an empty extension, required
    // as OpenSSL requires it.
    let renegotiation = extensions
        .get(RENEGOTIATION_INFO)
        .ok_or(Error::InsecureRenegotiation)?;
    if !read_renegotiation_info(renegotiation)?.is_empty() {
        return Err(Error::InsecureRenegotiation);
    }
    if let Some(data) = extensions.get(EC_POINT_FORMATS)
        && !offers_uncompressed(data)?
    {
        return Err(Error::IllegalParameter);
    }
    let extended_master_secret = match extensions.get(EXTENDED_MASTER_SECRET) {
        Some(data) => read_empty(data).map(|()| true)?,
        None => false,
    };
    // A server sends encrypt_then_mac only with a CBC suite (RFC 7366 §3).
    let encrypt_then_mac = match extensions.get(ENCRYPT_THEN_MAC) {
        Some(_) if !suite.is_cbc() => return Err(Error::IllegalParameter),
        Some(data) => read_empty(data).map(|()| true)?,
        None => false,
    };
    if let Some(data) = extensions.get(ALPN) {
        let names = read_protocols(data)?;
        let [name] = names[..] else {
            return Err(Error::IllegalParameter);
        };
        if !config
            .alpn_protocols()
            .iter()
            .any(|offered| offered == name)
        {
            return Err(Error::IllegalParameter);
        }
        cx.session.alpn = Some(name.to_vec());
    }
    if extensions
        .get(SERVER_NAME)
        .is_some_and(|data| !data.is_empty())
    {
        return Err(Error::DecodeError);
    }
    // RFC 8449 §4: in TLS 1.2 the limit counts the plaintext.
    if let Some(data) = extensions.get(RECORD_SIZE_LIMIT) {
        let limit = usize::from(read_record_size_limit(data)?);
        cx.out.set_record_limit(Some(limit + 1));
    }

    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&hello.random);
    let mut messages = offer.client_hello;
    messages.extend_from_slice(encoded);
    cx.session.version = Some(ProtocolVersion::Tls12);
    cx.session.tls12_suite = Some(suite);
    cx.session.extended_master_secret = extended_master_secret;
    cx.session.encrypt_then_mac = encrypt_then_mac;
    Ok(client_phase(WaitCertificate {
        shared: Shared {
            config,
            suite,
            client_random: offer.random,
            server_random,
            messages,
            extended_master_secret,
            encrypt_then_mac,
        },
    }))
}

/// The client's TLS 1.2 states, each named for the message it waits for.
pub(crate) enum State {
    Certificate(Box<WaitCertificate>),
    ServerKeyExchange(Box<WaitServerKeyExchange>),
    RequestOrDone(Box<WaitRequestOrDone>),
    ServerHelloDone(Box<WaitServerHelloDone>),
    ChangeCipherSpec(Box<WaitChangeCipherSpec>),
    Finished(Box<WaitFinished>),
}

impl State {
    /// Hands one handshake message to the state that takes it.
    pub(crate) fn handle(
        self,
        msg_type: u8,
        body: &[u8],
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        match (self, msg_type) {
            (state, kind::HELLO_REQUEST) if body.is_empty() => Ok(Phase::Client12(state)),
            (Self::Certificate(state), kind::CERTIFICATE) => state.handle(body, encoded, cx),
            (Self::ServerKeyExchange(state), kind::SERVER_KEY_EXCHANGE) => {
                state.handle(body, encoded, cx)
            }
            (Self::RequestOrDone(state), kind::CERTIFICATE_REQUEST) => {
                state.handle_request(body, encoded)
            }
            (Self::RequestOrDone(state), kind::SERVER_HELLO_DONE) => {
                client_flight(state.exchange, None, body, encoded, cx)
            }
            (Self::ServerHelloDone(state), kind::SERVER_HELLO_DONE) => {
                client_flight(state.exchange, Some(state.request), body, encoded, cx)
            }
            (Self::Finished(state), kind::FINISHED) => state.handle(body),
            (_, kind::HELLO_REQUEST) => Err(Error::DecodeError),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// The server's `change_cipher_spec`, which only
    /// [`WaitChangeCipherSpec`] takes.
    pub(crate) fn change_cipher_spec(self, cx: &mut Context<'_>) -> Result<Phase, Error> {
        match self {
            Self::ChangeCipherSpec(state) => {
                cx.read_key12 = Some(state.opener);
                Ok(client_phase(WaitFinished {
                    shared: state.shared,
                    master: state.master,
                }))
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }
}

fn client_phase(state: impl Into<State>) -> Phase {
    Phase::Client12(state.into())
}

/// What every state after the ServerHello carries.
pub(crate) struct Shared {
    config: Arc<ClientConfig>,
    suite: Tls12CipherSuite,
    client_random: [u8; 32],
    server_random: [u8; 32],
    /// Every handshake message so far.
    messages: Vec<u8>,
    extended_master_secret: bool,
    encrypt_then_mac: bool,
}

impl Shared {
    fn hash(&self) -> TranscriptHash {
        TranscriptHash::of(self.suite.prf_hash(), &self.messages)
    }

    /// Writes `message` in the clear and adds it to the transcript.
    fn send_plaintext(&mut self, message: &[u8], cx: &mut Context<'_>) -> Result<(), Error> {
        cx.out.plaintext_handshake(message)?;
        self.messages.extend_from_slice(message);
        Ok(())
    }
}

pub(crate) struct WaitCertificate {
    shared: Shared,
}

impl WaitCertificate {
    /// The server's chain, checked by the verifier with the server name,
    /// and a key of the kind the suite needs (RFC 8422 §5.3).
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let entries = decode_certificate(body)?;
        let mut chain = Vec::with_capacity(entries.len());
        for der in entries {
            chain.push(Certificate::from_der(der).map_err(|_| Error::BadCertificate)?);
        }
        let Some((end_entity, intermediates)) = chain.split_first() else {
            return Err(Error::DecodeError);
        };
        let key = end_entity
            .public_key()
            .map_err(|_| Error::UnsupportedCertificate)?;
        if !self.shared.suite.authentication().takes(&key) {
            return Err(Error::UnsupportedCertificate);
        }
        let config = &self.shared.config;
        config
            .verifier()
            .verify(end_entity, intermediates, config.server_name(), cx.now)?;
        self.shared.messages.extend_from_slice(encoded);
        cx.session.peer_certificates = chain;
        Ok(client_phase(WaitServerKeyExchange {
            shared: self.shared,
            key,
        }))
    }
}

pub(crate) struct WaitServerKeyExchange {
    shared: Shared,
    key: PublicKey,
}

impl WaitServerKeyExchange {
    /// The server's ECDHE share: a group the client offered, and a
    /// signature in a scheme it offered, over both randoms and the share
    /// (RFC 8422 §5.4).
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let exchange = ServerKeyExchange::decode(body)?;
        let config = &self.shared.config;
        let group = NamedGroup::from_code(exchange.group)
            .filter(|group| is_tls12_group(*group) && config.groups().contains(group))
            .ok_or(Error::UnofferedGroup)?;
        let scheme = SignatureScheme::from_code(exchange.scheme)
            .filter(|scheme| {
                scheme.is_supported_tls12() && config.signature_schemes().contains(scheme)
            })
            .ok_or(Error::UnofferedSignatureScheme)?;
        let mut signed = Vec::with_capacity(64 + exchange.params.len());
        signed.extend_from_slice(&self.shared.client_random);
        signed.extend_from_slice(&self.shared.server_random);
        signed.extend_from_slice(exchange.params);
        scheme.verify_tls12(&self.key, &signed, exchange.signature)?;
        self.shared.messages.extend_from_slice(encoded);
        cx.session.peer_scheme = Some(scheme);
        cx.session.group = Some(group);
        cx.session.origin_group = Some(group);
        Ok(client_phase(WaitRequestOrDone {
            exchange: Exchange {
                shared: self.shared,
                group,
                server_share: exchange.public.to_vec(),
            },
        }))
    }
}

/// Whether TLS 1.2 runs `group`: the ECDHE groups only (RFC 8422 §5.1.1);
/// the post-quantum groups are TLS 1.3's.
pub(crate) fn is_tls12_group(group: NamedGroup) -> bool {
    group.is_supported() && matches!(group.kind(), GroupKind::Ecdhe(_))
}

/// The transcript and the server's ECDHE share.
pub(crate) struct Exchange {
    shared: Shared,
    group: NamedGroup,
    server_share: Vec<u8>,
}

/// What a CertificateRequest asked for.
struct Request {
    certificate_types: Vec<u8>,
    schemes: Vec<u16>,
}

pub(crate) struct WaitRequestOrDone {
    exchange: Exchange,
}

impl WaitRequestOrDone {
    fn handle_request(mut self, body: &[u8], encoded: &[u8]) -> Result<Phase, Error> {
        let request = CertificateRequest12::decode(body)?;
        let request = Request {
            certificate_types: request.certificate_types.to_vec(),
            schemes: request.schemes.iter().collect(),
        };
        self.exchange.shared.messages.extend_from_slice(encoded);
        Ok(client_phase(WaitServerHelloDone {
            exchange: self.exchange,
            request,
        }))
    }
}

pub(crate) struct WaitServerHelloDone {
    exchange: Exchange,
    request: Request,
}

/// Answers ServerHelloDone with the client's flight: its certificate if
/// asked, ClientKeyExchange, its CertificateVerify if it sent a
/// certificate, `change_cipher_spec`, and Finished under the new keys.
fn client_flight(
    exchange: Exchange,
    request: Option<Request>,
    body: &[u8],
    encoded: &[u8],
    cx: &mut Context<'_>,
) -> Result<Phase, Error> {
    if !body.is_empty() {
        return Err(Error::DecodeError);
    }
    let Exchange {
        mut shared,
        group,
        server_share,
    } = exchange;
    shared.messages.extend_from_slice(encoded);
    let config = Arc::clone(&shared.config);
    // A certificate of a type the request names, with a scheme it names,
    // chosen in the server's order; or none, as an empty Certificate.
    let certified = request.as_ref().and_then(|request| {
        let certified = config.certificate()?;
        let kind = Tls12Authentication::of_private(certified.key())?;
        if !request.certificate_types.contains(&kind.certificate_type()) {
            return None;
        }
        let scheme = certified
            .choose_scheme_tls12(config.signature_schemes(), request.schemes.iter().copied())?;
        Some((certified, scheme))
    });
    if request.is_some() {
        let chain = certified.map_or(&[][..], |(certified, _)| certified.chain());
        let message = encode_certificate(chain.iter().map(Certificate::to_der))?;
        shared.send_plaintext(&message, cx)?;
    }
    let (public, pre_master_secret) = group::respond(group, &server_share, cx.rng)?;
    let message = encode_client_key_exchange(&public)?;
    shared.send_plaintext(&message, cx)?;
    let master = master_secret(&shared, pre_master_secret.as_bytes())?;
    drop(pre_master_secret);
    if let Some((certified, scheme)) = certified {
        let signature = scheme.sign_tls12(certified.key(), &shared.messages, cx.rng)?;
        let message = encode_certificate_verify(scheme.code(), &signature)?;
        shared.send_plaintext(&message, cx)?;
        cx.session.local_scheme = Some(scheme);
    }
    cx.log("CLIENT_RANDOM", master.as_bytes());
    let (sealer, opener) = record_keys(&shared, &master, true, cx)?;
    cx.out.change_cipher_spec12(sealer)?;
    let verify_data = master.verify_data(FinishedLabel::Client, shared.hash().as_bytes())?;
    let finished = encode_finished(&verify_data)?;
    cx.out.handshake(&finished);
    shared.messages.extend_from_slice(&finished);
    Ok(client_phase(WaitChangeCipherSpec {
        shared,
        master,
        opener,
    }))
}

/// The master secret of `shared`'s handshake, extended over the
/// transcript through ClientKeyExchange when both sides offered it (RFC
/// 7627 §4).
pub(crate) fn master_secret(
    shared_handshake: &Shared,
    pre_master_secret: &[u8],
) -> Result<MasterSecret, Error> {
    master_secret_of(
        shared_handshake.suite,
        shared_handshake.extended_master_secret,
        pre_master_secret,
        &shared_handshake.messages,
        &shared_handshake.client_random,
        &shared_handshake.server_random,
    )
}

/// The master secret of a handshake whose transcript through
/// ClientKeyExchange is `messages`.
pub(crate) fn master_secret_of(
    suite: Tls12CipherSuite,
    extended: bool,
    pre_master_secret: &[u8],
    messages: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> Result<MasterSecret, Error> {
    if extended {
        let session_hash = TranscriptHash::of(suite.prf_hash(), messages);
        MasterSecret::derive_extended(suite, pre_master_secret, session_hash.as_bytes())
    } else {
        MasterSecret::derive(suite, pre_master_secret, client_random, server_random)
    }
}

/// The sealer of this side's records and the opener of the peer's, from
/// the key block (RFC 5246 §6.3), and the key block wiped.
fn record_keys(
    shared: &Shared,
    master: &MasterSecret,
    client: bool,
    cx: &mut Context<'_>,
) -> Result<(Sealer12, Opener12), Error> {
    keys_for(
        shared.suite,
        shared.encrypt_then_mac,
        master,
        &shared.client_random,
        &shared.server_random,
        client,
        cx,
    )
}

/// [`record_keys`] for a side that writes as the client (`client`) or the
/// server.
pub(crate) fn keys_for(
    suite: Tls12CipherSuite,
    encrypt_then_mac: bool,
    master: &MasterSecret,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    client: bool,
    cx: &mut Context<'_>,
) -> Result<(Sealer12, Opener12), Error> {
    let block = master.key_block(suite, client_random, server_random)?;
    let mut seed = [0u8; 16];
    cx.rng.fill_bytes(&mut seed).map_err(|_| Error::Random)?;
    let sealer = Sealer12::new(suite, block.direction(client), encrypt_then_mac, &seed);
    seed.zeroize();
    let opener = Opener12::new(suite, block.direction(!client), encrypt_then_mac)?;
    Ok((sealer?, opener))
}

pub(crate) struct WaitChangeCipherSpec {
    shared: Shared,
    master: MasterSecret,
    opener: Opener12,
}

pub(crate) struct WaitFinished {
    shared: Shared,
    master: MasterSecret,
}

impl WaitFinished {
    fn handle(self, body: &[u8]) -> Result<Phase, Error> {
        self.master
            .check_finished(FinishedLabel::Server, self.shared.hash().as_bytes(), body)?;
        Ok(Phase::Connected12(Box::new(Traffic12 {
            master: self.master,
            client_random: self.shared.client_random,
            server_random: self.shared.server_random,
        })))
    }
}

macro_rules! into_state {
    ($($variant:ident => $state:ident),*) => {
        $(impl From<$state> for State {
            fn from(state: $state) -> Self {
                Self::$variant(Box::new(state))
            }
        })*
    };
}

into_state!(
    Certificate => WaitCertificate,
    ServerKeyExchange => WaitServerKeyExchange,
    RequestOrDone => WaitRequestOrDone,
    ServerHelloDone => WaitServerHelloDone,
    ChangeCipherSpec => WaitChangeCipherSpec,
    Finished => WaitFinished
);
