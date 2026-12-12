//! The client's TLS 1.2 handshake (RFC 5246 §7.3) as a state machine whose
//! states are types, entered when a server answers the ClientHello with a
//! TLS 1.2 ServerHello.
//!
//! ```text
//! ServerHello (full) → WaitCertificate, or WaitServerKeyExchange for PSK and ECDHE_PSK
//!   WaitCertificate ─Certificate→ WaitServerKeyExchange (ECDHE, RSA_PSK), WaitRequestOrDone (RSA)
//!   either of those ─CertificateStatus→ itself, once, right after the Certificate, when the
//!       ServerHello announced it (RFC 6066 §8)
//!   WaitServerKeyExchange ─ServerKeyExchange→ WaitRequestOrDone
//!   WaitServerKeyExchange ─ServerHelloDone (PSK, RSA_PSK, no hint)→ WaitTicket or WaitChangeCipherSpec
//!   WaitServerKeyExchange ─CertificateRequest (RSA_PSK, no hint)→ WaitServerHelloDone
//!   WaitRequestOrDone ─CertificateRequest→ WaitServerHelloDone
//!   WaitRequestOrDone, WaitServerHelloDone ─ServerHelloDone→ WaitTicket or WaitChangeCipherSpec,
//!       after [Certificate,] ClientKeyExchange, [CertificateVerify,] ChangeCipherSpec, Finished
//!   WaitTicket ─NewSessionTicket→ WaitChangeCipherSpec
//!   WaitChangeCipherSpec ─ChangeCipherSpec→ WaitFinished
//!   WaitFinished ─Finished→ connected
//! ServerHello (resumed) → WaitTicket or WaitChangeCipherSpec
//!   WaitFinished ─Finished→ connected, after ChangeCipherSpec, Finished
//! ```
//!
//! Each state takes only its own message, so none can be skipped or
//! reordered; a HelloRequest is passed over during the handshake (RFC 5246
//! §7.4.1.1). The transcript is every handshake message so far, kept whole:
//! a CertificateVerify signs it under the scheme's own digest. A client
//! with a session store offers a TLS 1.2 session from it, by its ID or its
//! ticket (RFC 5077 §3.4), and keeps each session with the extended master
//! secret that it makes or resumes.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_pkey::dh;
use oxi_ssl_pkey::rsa::RsaPublicKey;
use oxi_ssl_x509::Certificate;
use zeroize::{Zeroize, Zeroizing};

use crate::connection::{Context, Phase};
use crate::extension::{
    ALPN, EC_POINT_FORMATS, ENCRYPT_THEN_MAC, EXTENDED_MASTER_SECRET, MAX_FRAGMENT_LENGTH,
    RECORD_SIZE_LIMIT, RENEGOTIATION_INFO, SERVER_NAME, SESSION_TICKET, STATUS_REQUEST, read_empty,
    read_protocols, read_record_size_limit,
};
use crate::group;
use crate::message::{
    DOWNGRADE_SENTINELS, LEGACY_HELLO_VERSION, ServerHello, encode_certificate_verify,
    encode_finished, kind,
};
use crate::resumption::{MAX_TICKET_LIFETIME, Session12, Tls12Session};
use crate::tls12::Traffic12;
use crate::tls12::dhe;
use crate::tls12::key_exchange::{Premaster, encrypt_premaster, psk_premaster};
use crate::tls12::message::{
    CertificateRequest12, ClientKeyExchange, DhParams, DheServerKeyExchange, NewSessionTicket12,
    PskServerKeyExchange, ServerKeyExchange, decode_certificate, decode_certificate_status,
    encode_certificate, offers_uncompressed, read_renegotiation_info,
};
use crate::tls12::prf::{FinishedLabel, MasterSecret};
use crate::tls12::record::{Opener12, Sealer12};
use crate::tls12::suite::{Tls12Authentication, Tls12KeyExchange, usage_signs};
use crate::{
    ClientConfig, EarlyData, Error, GroupKind, NamedGroup, ProtocolVersion, SignatureScheme,
    Tls12CipherSuite, TranscriptHash,
};

/// How long a client keeps a session the server gave no lifetime for: two
/// hours, the timeout both oracles give a TLS 1.2 session (`s_client`
/// prints `Timeout : 7200 (sec)`, and `s_server`'s tickets carry the same
/// lifetime hint).
const DEFAULT_SESSION_LIFETIME: u32 = 7200;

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
    /// The TLS 1.2 session the ClientHello offered, by its ID or its
    /// ticket.
    pub(crate) session: Option<Tls12Session>,
}

/// Takes a TLS 1.2 ServerHello: the version, the downgrade sentinel, the
/// suite, the extensions the ClientHello offered, and whether the server
/// resumes the session offered, by echoing its session ID.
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
    // A server that echoes the session ID resumes the session it names
    // (RFC 5246 §7.4.1.3, RFC 5077 §3.4), which the client must have
    // offered.
    let echoed = !hello.session_id_echo.is_empty() && hello.session_id_echo == offer.session_id;
    let resumed = match (echoed, offer.session) {
        (true, Some(session)) => Some(session),
        (true, None) => return Err(Error::IllegalParameter),
        (false, _) => None,
    };
    let suite = Tls12CipherSuite::from_code(hello.cipher_suite)
        .filter(|suite| config.offers_tls12_suite(*suite))
        .ok_or(Error::UnofferedCipherSuite)?;
    // A resumption runs the session's suite (RFC 5246 §7.4.1.3).
    if resumed
        .as_ref()
        .is_some_and(|session| session.state.suite != suite)
    {
        return Err(Error::IllegalParameter);
    }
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
    // Every session kept has the extended master secret, and a server that
    // resumes one must keep it (RFC 7627 §5.3).
    if resumed.is_some() && !extended_master_secret {
        return Err(Error::ExtendedMasterSecretRequired);
    }
    // A server sends encrypt_then_mac only with a CBC suite (RFC 7366 §3).
    let encrypt_then_mac = match extensions.get(ENCRYPT_THEN_MAC) {
        Some(_) if !suite.is_cbc() => return Err(Error::IllegalParameter),
        Some(data) => read_empty(data).map(|()| true)?,
        None => false,
    };
    // A NewSessionTicket follows (RFC 5077 §3.2).
    let ticket_coming = match extensions.get(SESSION_TICKET) {
        Some(data) => read_empty(data).map(|()| true)?,
        None => false,
    };
    // A CertificateStatus may follow the Certificate (RFC 6066 §8), so a
    // suite without one has none.
    let status_announced = match extensions.get(STATUS_REQUEST) {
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
    if let Some(data) = extensions.get(MAX_FRAGMENT_LENGTH) {
        let len = crate::client::agreed_fragment_length(&config, data)?;
        cx.out.set_fragment_limit(len);
        cx.read_fragment_limit = Some(len);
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
    let shared = Shared {
        config,
        suite,
        client_random: offer.random,
        server_random,
        messages,
        extended_master_secret,
        encrypt_then_mac,
        ticket_coming,
        status_expected: false,
        session_id: hello.session_id_echo.to_vec(),
        new_ticket: None,
    };
    if let Some(session) = resumed {
        return resume(shared, session, cx);
    }
    let kx = suite.key_exchange();
    Ok(if kx.has_certificate() {
        client_phase(WaitCertificate {
            shared,
            status_announced,
        })
    } else {
        client_phase(WaitServerKeyExchange {
            shared,
            key: None,
            optional: kx == Tls12KeyExchange::Psk,
        })
    })
}

/// The abbreviated handshake (RFC 5246 §7.3): keys from the session's
/// master secret and the new randoms, then the server's
/// `change_cipher_spec` and Finished, which the client answers.
fn resume(shared: Shared, session: Tls12Session, cx: &mut Context<'_>) -> Result<Phase, Error> {
    let master = session.state.master.duplicate();
    cx.session.resumed = true;
    cx.session.peer_certificates = session.state.peer_chain.clone();
    cx.session
        .psk_identity
        .clone_from(&session.state.psk_identity);
    cx.log("CLIENT_RANDOM", master.as_bytes());
    let (sealer, opener) = record_keys(&shared, &master, true, cx)?;
    let wait = WaitChangeCipherSpec {
        shared,
        master,
        opener,
        resumed: Some(Resumed { sealer, session }),
    };
    Ok(if wait.shared.ticket_coming {
        client_phase(WaitTicket { next: wait })
    } else {
        client_phase(wait)
    })
}

/// The client's TLS 1.2 states, each named for the message it waits for.
pub(crate) enum State {
    Certificate(Box<WaitCertificate>),
    ServerKeyExchange(Box<WaitServerKeyExchange>),
    RequestOrDone(Box<WaitRequestOrDone>),
    ServerHelloDone(Box<WaitServerHelloDone>),
    Ticket(Box<WaitTicket>),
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
            (Self::ServerKeyExchange(mut state), kind::CERTIFICATE_STATUS)
                if state.shared.status_expected =>
            {
                state.shared.certificate_status(body, encoded, cx)?;
                Ok(Phase::Client12(Self::ServerKeyExchange(state)))
            }
            (Self::RequestOrDone(mut state), kind::CERTIFICATE_STATUS)
                if state.exchange.shared.status_expected =>
            {
                state
                    .exchange
                    .shared
                    .certificate_status(body, encoded, cx)?;
                Ok(Phase::Client12(Self::RequestOrDone(state)))
            }
            (Self::ServerKeyExchange(state), kind::SERVER_KEY_EXCHANGE) => {
                state.handle(body, encoded, cx)
            }
            (Self::ServerKeyExchange(state), kind::SERVER_HELLO_DONE) if state.optional => {
                let exchange = state.without_hint()?;
                client_flight(exchange, None, body, encoded, cx)
            }
            (Self::ServerKeyExchange(state), kind::CERTIFICATE_REQUEST)
                if state.optional
                    && state
                        .shared
                        .suite
                        .key_exchange()
                        .allows_client_certificate() =>
            {
                let exchange = state.without_hint()?;
                WaitRequestOrDone { exchange }.handle_request(body, encoded, cx)
            }
            (Self::RequestOrDone(state), kind::CERTIFICATE_REQUEST)
                if state
                    .exchange
                    .shared
                    .suite
                    .key_exchange()
                    .allows_client_certificate() =>
            {
                state.handle_request(body, encoded, cx)
            }
            (Self::RequestOrDone(state), kind::SERVER_HELLO_DONE) => {
                client_flight(state.exchange, None, body, encoded, cx)
            }
            (Self::ServerHelloDone(state), kind::SERVER_HELLO_DONE) => {
                client_flight(state.exchange, Some(state.request), body, encoded, cx)
            }
            (Self::Ticket(state), kind::NEW_SESSION_TICKET) => state.handle(body, encoded),
            (Self::Finished(state), kind::FINISHED) => state.handle(body, encoded, cx),
            (_, kind::HELLO_REQUEST) => Err(Error::DecodeError),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// The server's `change_cipher_spec`, which only
    /// [`WaitChangeCipherSpec`] takes.
    pub(crate) fn change_cipher_spec(self, cx: &mut Context<'_>) -> Result<Phase, Error> {
        match self {
            Self::ChangeCipherSpec(state) => {
                let WaitChangeCipherSpec {
                    shared,
                    master,
                    opener,
                    resumed,
                } = *state;
                cx.read_key12 = Some(opener);
                Ok(client_phase(WaitFinished {
                    shared,
                    master,
                    resumed,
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
    /// Whether the ServerHello announced a NewSessionTicket.
    ticket_coming: bool,
    /// Whether a CertificateStatus may come now: the ServerHello announced
    /// it, the Certificate came, and nothing has come since.
    status_expected: bool,
    /// The ServerHello's session ID.
    session_id: Vec<u8>,
    /// The ticket a NewSessionTicket brought, and its lifetime.
    new_ticket: Option<(Vec<u8>, u32)>,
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

    /// The pre-shared key of a PSK suite.
    fn psk(&self) -> Result<&crate::ExternalPsk, Error> {
        self.config.psk().ok_or(Error::UnofferedCipherSuite)
    }

    /// Takes the CertificateStatus: the end-entity certificate's OCSP
    /// response, kept for the caller unread. No second one may come.
    fn certificate_status(
        &mut self,
        body: &[u8],
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<(), Error> {
        let response = decode_certificate_status(body)?;
        let mut ocsp = alloc::vec![None; cx.session.peer_certificates.len()];
        if let Some(first) = ocsp.first_mut() {
            *first = Some(response.to_vec());
        }
        cx.session.ocsp_responses = ocsp;
        self.messages.extend_from_slice(encoded);
        self.status_expected = false;
        Ok(())
    }
}

pub(crate) struct WaitCertificate {
    shared: Shared,
    /// Whether the ServerHello announced a CertificateStatus.
    status_announced: bool,
}

impl WaitCertificate {
    /// The server's chain, checked by the verifier with the server name,
    /// and a key the suite takes: one that signs the ECDHE share (RFC 8422
    /// §5.3), or an RSA key under rsaEncryption for RSA key exchange.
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
        if !self.shared.suite.takes_certificate(&key) {
            return Err(Error::UnsupportedCertificate);
        }
        let config = &self.shared.config;
        // The CertificateStatus comes after this message, so the chain is
        // checked without it, as OpenSSL checks it.
        config.verifier().verify_with_key(
            end_entity,
            &key,
            intermediates,
            &[],
            config.server_name(),
            cx.now,
        )?;
        // A key that signs the share must be one its certificate lets sign,
        // which both oracles' clients check after the chain.
        if self.shared.suite.authentication() == Tls12Authentication::Ecdsa
            && !usage_signs(end_entity)
        {
            return Err(Error::CertificateNotForSigning);
        }
        self.shared.messages.extend_from_slice(encoded);
        self.shared.status_expected = self.status_announced;
        cx.session.peer_certificates = chain.into();
        Ok(match (self.shared.suite.key_exchange(), key) {
            (Tls12KeyExchange::Rsa, PublicKey::Rsa(key)) => client_phase(WaitRequestOrDone {
                exchange: Exchange {
                    shared: self.shared,
                    server: ServerShare::Rsa(key),
                },
            }),
            (kx, key) => client_phase(WaitServerKeyExchange {
                shared: self.shared,
                key: Some(key),
                optional: kx == Tls12KeyExchange::RsaPsk,
            }),
        })
    }
}

pub(crate) struct WaitServerKeyExchange {
    shared: Shared,
    /// The server's key, from its certificate.
    key: Option<PublicKey>,
    /// Whether the ServerKeyExchange may be left out, as PSK and RSA_PSK
    /// leave it out without an identity hint (RFC 4279 §2).
    optional: bool,
}

impl WaitServerKeyExchange {
    /// The server's ServerKeyExchange: an ECDHE share in a group the client
    /// offered, signed in a scheme it offered over both randoms and the
    /// share (RFC 8422 §5.4); for DHE, the server's DH parameters and
    /// public value, signed the same way, in a group the client takes and
    /// with the value checked in full (RFC 7919 §3); for ECDHE_PSK and
    /// DHE_PSK the share unsigned after an identity hint (RFC 5489 §2, RFC
    /// 4279 §3); for PSK and RSA_PSK the hint alone. The hint is passed
    /// over.
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        self.shared.status_expected = false;
        let kx = self.shared.suite.key_exchange();
        let server = match kx {
            Tls12KeyExchange::Ecdhe => {
                let exchange = ServerKeyExchange::decode(body)?;
                let group = offered_group(&self.shared.config, exchange.group)?;
                let scheme = self.verify(exchange.params, exchange.scheme, exchange.signature)?;
                cx.session.peer_scheme = Some(scheme);
                cx.session.group = Some(group);
                cx.session.origin_group = Some(group);
                ServerShare::Ecdhe(group, exchange.public.to_vec())
            }
            Tls12KeyExchange::Dhe => {
                let exchange = DheServerKeyExchange::decode(body)?;
                let scheme = self.verify(exchange.params, exchange.scheme, exchange.signature)?;
                cx.session.peer_scheme = Some(scheme);
                ServerShare::Dhe(self.dh_share(&exchange.dh, cx)?)
            }
            _ => {
                let exchange = PskServerKeyExchange::decode(kx, body)?;
                match (exchange.ecdhe, exchange.dhe) {
                    (Some((code, public)), _) => {
                        let group = offered_group(&self.shared.config, code)?;
                        cx.session.group = Some(group);
                        cx.session.origin_group = Some(group);
                        ServerShare::EcdhePsk(group, public.to_vec())
                    }
                    (None, Some(dh)) => ServerShare::DhePsk(self.dh_share(&dh, cx)?),
                    (None, None) => self.hintless_share()?,
                }
            }
        };
        self.shared.messages.extend_from_slice(encoded);
        Ok(client_phase(WaitRequestOrDone {
            exchange: Exchange {
                shared: self.shared,
                server,
            },
        }))
    }

    /// Checks the server's signature over both randoms and `params`, in
    /// `scheme`, which must be one the client offered, with the key of its
    /// certificate (RFC 5246 §7.4.3), and returns the scheme.
    fn verify(
        &self,
        params: &[u8],
        scheme: u16,
        signature: &[u8],
    ) -> Result<SignatureScheme, Error> {
        let config = &self.shared.config;
        let scheme = SignatureScheme::from_code(scheme)
            .filter(|scheme| {
                scheme.is_supported_tls12() && config.signature_schemes().contains(scheme)
            })
            .ok_or(Error::UnofferedSignatureScheme)?;
        let key = self.key.as_ref().ok_or(Error::UnexpectedMessage)?;
        let mut signed = Vec::with_capacity(64 + params.len());
        signed.extend_from_slice(&self.shared.client_random);
        signed.extend_from_slice(&self.shared.server_random);
        signed.extend_from_slice(params);
        scheme.verify_tls12(key, &signed, signature)?;
        Ok(scheme)
    }

    /// The server's DH public value in its group, both checked (RFC 7919
    /// §3): a group the client takes, and a value in range and in the
    /// subgroup. The session records an FFDHE group by name.
    fn dh_share(&self, dh: &DhParams<'_>, cx: &mut Context<'_>) -> Result<dh::PublicKey, Error> {
        let group = dhe::server_group(dh.p, dh.g, self.shared.config.groups())?;
        let peer = dhe::peer_key(group, dh.ys)?;
        cx.session.group = dhe::named(group);
        cx.session.origin_group = dhe::named(group);
        Ok(peer)
    }

    /// The exchange when no ServerKeyExchange came, as PSK and RSA_PSK
    /// allow without a hint.
    fn without_hint(mut self) -> Result<Exchange, Error> {
        let server = self.hintless_share()?;
        Ok(Exchange {
            shared: self.shared,
            server,
        })
    }

    /// The server's part of a PSK or RSA_PSK exchange, which carries no
    /// share: nothing, or the RSA key of its certificate.
    fn hintless_share(&mut self) -> Result<ServerShare, Error> {
        match (self.shared.suite.key_exchange(), self.key.take()) {
            (Tls12KeyExchange::Psk, _) => Ok(ServerShare::Psk),
            (Tls12KeyExchange::RsaPsk, Some(PublicKey::Rsa(key))) => Ok(ServerShare::RsaPsk(key)),
            _ => Err(Error::DecodeError),
        }
    }
}

/// The group with code point `code`, if the client offered it and TLS 1.2
/// runs it.
fn offered_group(config: &ClientConfig, code: u16) -> Result<NamedGroup, Error> {
    NamedGroup::from_code(code)
        .filter(|group| is_tls12_group(*group) && config.groups().contains(group))
        .ok_or(Error::UnofferedGroup)
}

/// Whether TLS 1.2 runs `group`: the ECDHE groups only (RFC 8422 §5.1.1);
/// the post-quantum groups are TLS 1.3's.
pub(crate) fn is_tls12_group(group: NamedGroup) -> bool {
    group.is_supported() && matches!(group.kind(), GroupKind::Ecdhe(_))
}

/// What the server gave toward the key exchange.
enum ServerShare {
    /// Its ECDHE share, in this group.
    Ecdhe(NamedGroup, Vec<u8>),
    /// The RSA key of its certificate.
    Rsa(RsaPublicKey),
    Psk,
    EcdhePsk(NamedGroup, Vec<u8>),
    RsaPsk(RsaPublicKey),
    /// Its DH public value, checked, in the group it chose.
    Dhe(dh::PublicKey),
    DhePsk(dh::PublicKey),
}

/// The transcript and the server's part of the key exchange.
pub(crate) struct Exchange {
    shared: Shared,
    server: ServerShare,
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
    fn handle_request(
        mut self,
        body: &[u8],
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        let request = CertificateRequest12::decode(body)?;
        let authorities = request.authorities.clone();
        let request = Request {
            certificate_types: request.certificate_types.to_vec(),
            schemes: request.schemes.iter().collect(),
        };
        cx.session.requested_schemes = Some(request.schemes.clone());
        cx.session.requested_certificate_types = Some(request.certificate_types.clone());
        cx.session.requested_authorities = Some(authorities);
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
    let Exchange { mut shared, server } = exchange;
    shared.messages.extend_from_slice(encoded);
    let config = Arc::clone(&shared.config);
    // A certificate of a type the request names, with a scheme it names,
    // chosen in the server's order; or none, as an empty Certificate.
    let certified = match &request {
        Some(request) => config.answer(
            false,
            &request.schemes,
            cx.session.requested_authorities.as_deref(),
            Some(&request.certificate_types),
        )?,
        None => None,
    };
    if request.is_some() {
        let chain = certified.map_or(&[][..], |(certified, _)| certified.chain());
        let message = encode_certificate(chain.iter().map(Certificate::to_der))?;
        shared.send_plaintext(&message, cx)?;
    }
    let kx = shared.suite.key_exchange();
    let (public, premaster) = match server {
        ServerShare::Ecdhe(group, share) => {
            let (public, secret) = group::respond(group, &share, cx.rng)?;
            (public, Premaster::Shared(secret))
        }
        ServerShare::Rsa(key) => {
            let (encrypted, secret) = encrypt_premaster(&key, LEGACY_HELLO_VERSION, cx.rng)?;
            cx.log_rsa(&encrypted, secret.as_bytes());
            (encrypted, Premaster::Rsa(secret))
        }
        ServerShare::Psk => {
            let psk = shared.psk()?.key();
            let zeros = Zeroizing::new(alloc::vec![0u8; psk.len()]);
            (Vec::new(), Premaster::Psk(psk_premaster(&zeros, psk)?))
        }
        ServerShare::EcdhePsk(group, share) => {
            let (public, secret) = group::respond(group, &share, cx.rng)?;
            let premaster = psk_premaster(secret.as_bytes(), shared.psk()?.key())?;
            (public, Premaster::Psk(premaster))
        }
        ServerShare::RsaPsk(key) => {
            let (encrypted, secret) = encrypt_premaster(&key, LEGACY_HELLO_VERSION, cx.rng)?;
            cx.log_rsa(&encrypted, secret.as_bytes());
            let premaster = psk_premaster(secret.as_bytes(), shared.psk()?.key())?;
            (encrypted, Premaster::Psk(premaster))
        }
        ServerShare::Dhe(peer) => {
            let (public, z) = dh_agree(&peer, cx)?;
            (public, Premaster::Dh(z))
        }
        ServerShare::DhePsk(peer) => {
            let (public, z) = dh_agree(&peer, cx)?;
            let premaster = psk_premaster(z.as_bytes(), shared.psk()?.key())?;
            (public, Premaster::Psk(premaster))
        }
    };
    let identity = if kx.uses_psk() {
        Some(shared.psk()?.identity().to_vec())
    } else {
        None
    };
    let message = ClientKeyExchange {
        psk_identity: identity.as_deref(),
        exchange: &public,
    }
    .encode(kx)?;
    shared.send_plaintext(&message, cx)?;
    cx.session.psk_identity = identity;
    let master = master_secret(&shared, premaster.as_bytes())?;
    drop(premaster);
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
    let wait = WaitChangeCipherSpec {
        shared,
        master,
        opener,
        resumed: None,
    };
    Ok(if wait.shared.ticket_coming {
        client_phase(WaitTicket { next: wait })
    } else {
        client_phase(wait)
    })
}

/// The client's half of a DHE exchange with the server's `peer` value: a
/// key pair made for it alone, its public value, and `Z`, the key pair
/// consumed by the agreement.
fn dh_agree(
    peer: &dh::PublicKey,
    cx: &mut Context<'_>,
) -> Result<(Vec<u8>, dh::SharedSecret), Error> {
    let group = peer.params().group().ok_or(Error::InsufficientSecurity)?;
    let (ephemeral, public) = dhe::Ephemeral::generate(group, cx.rng)?;
    Ok((public, ephemeral.agree(peer)?))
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

/// A resumption's sealer, for the client's reply to the server's
/// Finished, and the session it resumes, which the client keeps again.
struct Resumed {
    sealer: Sealer12,
    session: Tls12Session,
}

pub(crate) struct WaitTicket {
    next: WaitChangeCipherSpec,
}

impl WaitTicket {
    /// The server's NewSessionTicket (RFC 5077 §3.3), which the client
    /// keeps once the server's Finished verifies. An empty ticket is the
    /// server's way of sending none after all.
    fn handle(mut self, body: &[u8], encoded: &[u8]) -> Result<Phase, Error> {
        let ticket = NewSessionTicket12::decode(body)?;
        let shared = &mut self.next.shared;
        shared.messages.extend_from_slice(encoded);
        let lifetime = match ticket.lifetime_hint {
            0 => DEFAULT_SESSION_LIFETIME,
            hint => hint.min(MAX_TICKET_LIFETIME),
        };
        shared.new_ticket = (!ticket.ticket.is_empty()).then(|| (ticket.ticket.to_vec(), lifetime));
        Ok(client_phase(self.next))
    }
}

pub(crate) struct WaitChangeCipherSpec {
    shared: Shared,
    master: MasterSecret,
    opener: Opener12,
    resumed: Option<Resumed>,
}

pub(crate) struct WaitFinished {
    shared: Shared,
    master: MasterSecret,
    resumed: Option<Resumed>,
}

impl WaitFinished {
    /// The server's Finished; after a resumption, then the client's
    /// `change_cipher_spec` and Finished. The session is kept.
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let Self {
            mut shared,
            master,
            resumed,
        } = self;
        master.check_finished(FinishedLabel::Server, shared.hash().as_bytes(), body)?;
        let kept = match resumed {
            Some(Resumed { sealer, session }) => {
                shared.messages.extend_from_slice(encoded);
                cx.out.change_cipher_spec12(sealer)?;
                let verify_data =
                    master.verify_data(FinishedLabel::Client, shared.hash().as_bytes())?;
                cx.out.handshake(&encode_finished(&verify_data)?);
                Some(session)
            }
            None => new_session(&shared, &master, cx),
        };
        if let (Some(mut session), Some(store)) = (kept, shared.config.session_store()) {
            // A ticket replaces any session ID (RFC 5077 §3.4), and an
            // earlier ticket.
            if let Some((ticket, lifetime)) = shared.new_ticket.take() {
                session.id.clear();
                session.ticket = Some(ticket);
                session.state.lifetime = lifetime;
                session.state.issued = cx.now;
            }
            if !session.id.is_empty() || session.ticket.is_some() {
                store.put_tls12(shared.config.server_name(), session);
            }
        }
        Ok(Phase::Connected12(Box::new(Traffic12 {
            master,
            client_random: shared.client_random,
            server_random: shared.server_random,
        })))
    }
}

/// The session a full handshake made, to keep: with the extended master
/// secret only (RFC 7627 §5.3), under the server's session ID until a
/// ticket replaces it.
fn new_session(shared: &Shared, master: &MasterSecret, cx: &Context<'_>) -> Option<Tls12Session> {
    if !shared.extended_master_secret {
        return None;
    }
    Some(Tls12Session {
        id: shared.session_id.clone(),
        ticket: None,
        state: Session12 {
            suite: shared.suite,
            master: master.duplicate(),
            issued: cx.now,
            lifetime: DEFAULT_SESSION_LIFETIME,
            server_name: shared.config.server_name().map(String::from),
            psk_identity: cx.session.psk_identity.clone(),
            peer_chain: cx.session.peer_certificates.clone(),
        },
    })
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
    Ticket => WaitTicket,
    ChangeCipherSpec => WaitChangeCipherSpec,
    Finished => WaitFinished
);
