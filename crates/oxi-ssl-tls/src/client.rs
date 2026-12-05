//! The client's handshake (RFC 9846 §4, Appendix A.1) as a state machine
//! whose states are types.
//!
//! ```text
//! start ─ClientHello→ WaitServerHello ─HelloRetryRequest→ WaitServerHello (retried)
//!   WaitServerHello ─ServerHello→ WaitEncryptedExtensions
//!   WaitEncryptedExtensions ─EncryptedExtensions→ WaitCertificateOrRequest
//!   WaitCertificateOrRequest ─CertificateRequest→ WaitCertificate
//!   WaitCertificateOrRequest ─Certificate→ WaitCertificateVerify
//!   WaitCertificate ─Certificate→ WaitCertificateVerify
//!   WaitCertificateVerify ─CertificateVerify→ WaitFinished
//!   WaitFinished ─Finished→ connected, after [Certificate, CertificateVerify,] Finished
//! ```
//!
//! Each state takes only its own message: any other is
//! `unexpected_message`, so no message can be skipped or reordered. The
//! client offers no PSK, so the server must authenticate with a
//! certificate.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_x509::Certificate;

use crate::codec::{CodeSet, Writer};
use crate::connection::{Context, Phase, Traffic};
use crate::extension::{
    self, ALPN, COOKIE, KEY_SHARE, SERVER_NAME, SIGNATURE_ALGORITHMS, SUPPORTED_GROUPS,
    SUPPORTED_VERSIONS, TLS13, read_cookie, read_group_list, read_protocols, read_scheme_list,
    read_selected_group, read_server_share, selected_version, write_protocols, write_server_name,
    write_supported_versions_client, write_u16_list,
};
use crate::group::KeyShare;
use crate::message::{
    CertificateMessage, CertificateRequest, CertificateVerify, DOWNGRADE_SENTINELS,
    LEGACY_HELLO_VERSION, ServerHello, decode_encrypted_extensions, encode, encode_certificate,
    encode_certificate_verify, encode_finished, kind,
};
use crate::signature::{Signer, certificate_verify_content};
use crate::{
    CipherSuite, ClientConfig, EarlySecret, Error, FinishedKey, HandshakeSecret, NamedGroup,
    SignatureScheme, Transcript,
};

/// What the ClientHello said that the server's answer is checked against.
struct Offer {
    random: [u8; 32],
    session_id: Vec<u8>,
    /// The types of the extensions the ClientHello carried.
    extensions: Vec<u16>,
}

/// One key share and the public half the ClientHello carried.
struct Share {
    private: KeyShare,
    public: Vec<u8>,
}

/// Sends the first ClientHello.
pub(crate) fn start(config: Arc<ClientConfig>, cx: &mut Context<'_>) -> Result<State, Error> {
    let mut random = [0u8; 32];
    cx.rng.fill_bytes(&mut random).map_err(|_| Error::Random)?;
    let mut session_id = Vec::new();
    if config.middlebox_compatibility() {
        session_id.resize(32, 0);
        cx.rng
            .fill_bytes(&mut session_id)
            .map_err(|_| Error::Random)?;
    }
    let mut shares = Vec::new();
    for &group in config.key_shares() {
        let (private, public) = KeyShare::generate(group, cx.rng)?;
        shares.push(Share { private, public });
    }
    let (hello, extensions) = encode_client_hello(&config, &random, &session_id, &shares, None)?;
    cx.out.first_client_hello(&hello)?;
    let mut transcript = Transcript::new();
    transcript.add(&hello);
    cx.session.client_random = random;
    cx.session.server_name = config.server_name().map(String::from);
    Ok(State::ServerHello(Box::new(WaitServerHello {
        config,
        offer: Offer {
            random,
            session_id,
            extensions,
        },
        shares,
        transcript,
        retry_suite: None,
    })))
}

/// Whether `name` is an IPv4 or IPv6 literal, which `server_name` may not
/// carry (RFC 6066 §3).
fn is_ip_literal(name: &str) -> bool {
    name.contains(':')
        || (name.split('.').count() == 4 && name.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// Writes a ClientHello, and returns it with the types of its extensions.
fn encode_client_hello(
    config: &ClientConfig,
    random: &[u8; 32],
    session_id: &[u8],
    shares: &[Share],
    cookie: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u16>), Error> {
    let mut types = Vec::new();
    let hello = encode(kind::CLIENT_HELLO, |w| {
        w.u16(LEGACY_HELLO_VERSION);
        w.bytes(random);
        w.vec8(|w| w.bytes(session_id));
        write_u16_list(w, config.cipher_suites().iter().map(|suite| suite.code()));
        w.vec8(|w| w.u8(0));
        w.vec16(|w| {
            if let Some(name) = config.server_name().filter(|name| !is_ip_literal(name)) {
                write_server_name(w, name.as_bytes());
                types.push(SERVER_NAME);
            }
            extension::write(w, SUPPORTED_GROUPS, |w| {
                write_u16_list(w, config.groups().iter().map(|group| group.code()));
            });
            extension::write(w, SIGNATURE_ALGORITHMS, |w| {
                write_u16_list(w, config.signature_schemes().iter().map(|s| s.code()));
            });
            types.extend([SUPPORTED_GROUPS, SIGNATURE_ALGORITHMS]);
            if !config.alpn_protocols().is_empty() {
                extension::write(w, ALPN, |w| {
                    write_protocols(w, config.alpn_protocols().iter().map(Vec::as_slice));
                });
                types.push(ALPN);
            }
            write_supported_versions_client(w);
            extension::write(w, KEY_SHARE, |w| write_shares(w, shares));
            types.extend([SUPPORTED_VERSIONS, KEY_SHARE]);
            if let Some(cookie) = cookie {
                extension::write(w, COOKIE, |w| w.vec16(|w| w.bytes(cookie)));
                types.push(COOKIE);
            }
        });
    })?;
    Ok((hello, types))
}

fn write_shares(w: &mut Writer, shares: &[Share]) {
    w.vec16(|w| {
        for share in shares {
            w.u16(share.private.group().code());
            w.vec16(|w| w.bytes(&share.public));
        }
    });
}

/// The client's handshake states, each named for the message it waits
/// for.
pub(crate) enum State {
    ServerHello(Box<WaitServerHello>),
    EncryptedExtensions(Box<WaitEncryptedExtensions>),
    CertificateOrRequest(Box<WaitCertificateOrRequest>),
    Certificate(Box<WaitCertificate>),
    CertificateVerify(Box<WaitCertificateVerify>),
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
            (Self::ServerHello(state), kind::SERVER_HELLO) => state.handle(body, encoded, cx),
            (Self::EncryptedExtensions(state), kind::ENCRYPTED_EXTENSIONS) => {
                state.handle(body, encoded, cx)
            }
            (Self::CertificateOrRequest(state), kind::CERTIFICATE_REQUEST) => {
                state.handle_request(body, encoded)
            }
            (Self::CertificateOrRequest(state), kind::CERTIFICATE) => {
                certificate(state.shared, None, body, encoded, cx)
            }
            (Self::Certificate(state), kind::CERTIFICATE) => {
                certificate(state.shared, Some(state.request), body, encoded, cx)
            }
            (Self::CertificateVerify(state), kind::CERTIFICATE_VERIFY) => {
                state.handle(body, encoded, cx)
            }
            (Self::Finished(state), kind::FINISHED) => state.handle(body, encoded, cx),
            _ => Err(Error::UnexpectedMessage),
        }
    }
}

/// Waiting for the ServerHello, or for a HelloRetryRequest when there has
/// been none.
pub(crate) struct WaitServerHello {
    config: Arc<ClientConfig>,
    offer: Offer,
    shares: Vec<Share>,
    transcript: Transcript,
    /// The suite a HelloRetryRequest chose, which the ServerHello must keep
    /// (§4.2.4). The group it asked for needs no record: the client then
    /// holds a share for that group alone, so a ServerHello naming another
    /// finds no share and is refused as an unoffered group.
    retry_suite: Option<CipherSuite>,
}

impl WaitServerHello {
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let hello = ServerHello::decode(body)?;
        let is_retry = hello.is_hello_retry_request();
        if is_retry && self.retry_suite.is_some() {
            return Err(Error::UnexpectedMessage);
        }
        let version = hello
            .extensions
            .as_ref()
            .and_then(|extensions| extensions.get(SUPPORTED_VERSIONS));
        let Some(version) = version else {
            let tail = &hello.random[24..];
            if !is_retry && DOWNGRADE_SENTINELS.iter().any(|sentinel| sentinel == tail) {
                return Err(Error::Downgrade);
            }
            return Err(Error::NoCommonVersion);
        };
        // The version is the one supported_versions selects, whatever
        // legacy_version says (§4.3.1).
        if selected_version(version)? != TLS13 {
            return Err(Error::IllegalParameter);
        }
        if hello.compression_method != 0 || hello.session_id_echo != self.offer.session_id {
            return Err(Error::InvalidLegacyField);
        }
        let suite = CipherSuite::from_code(hello.cipher_suite)
            .filter(|suite| self.config.cipher_suites().contains(suite))
            .ok_or(Error::UnofferedCipherSuite)?;
        let extensions = hello.extensions.unwrap_or_default();
        let unasked: &[u16] = if is_retry { &[COOKIE] } else { &[] };
        extensions.check_offered(&self.offer.extensions, unasked)?;
        if is_retry {
            let group = extensions
                .get(KEY_SHARE)
                .map(read_selected_group)
                .transpose()?;
            let cookie = extensions.get(COOKIE).map(read_cookie).transpose()?;
            self.retry(suite, group, cookie, encoded, cx)
        } else {
            let share = extensions.get(KEY_SHARE).ok_or(Error::MissingExtension)?;
            self.server_hello(suite, share, encoded, cx)
        }
    }

    fn retry(
        mut self,
        suite: CipherSuite,
        group: Option<u16>,
        cookie: Option<&[u8]>,
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        if group.is_none() && cookie.is_none() {
            return Err(Error::HelloRetryUnchanged);
        }
        let group = group
            .map(|code| {
                let group = NamedGroup::from_code(code)
                    .filter(|group| self.config.groups().contains(group))
                    .ok_or(Error::UnofferedGroup)?;
                if self
                    .shares
                    .iter()
                    .any(|share| share.private.group() == group)
                {
                    return Err(Error::HelloRetryUnchanged);
                }
                Ok(group)
            })
            .transpose()?;
        self.transcript.hello_retry_request(suite)?;
        self.transcript.add(encoded);
        if let Some(group) = group {
            let (private, public) = KeyShare::generate(group, cx.rng)?;
            self.shares = alloc::vec![Share { private, public }];
        }
        if self.config.middlebox_compatibility() {
            cx.out.change_cipher_spec()?;
        }
        let (hello, extensions) = encode_client_hello(
            &self.config,
            &self.offer.random,
            &self.offer.session_id,
            &self.shares,
            cookie,
        )?;
        cx.out.plaintext_handshake(&hello)?;
        self.transcript.add(&hello);
        self.offer.extensions = extensions;
        self.retry_suite = Some(suite);
        cx.session.hello_retried = true;
        Ok(client_phase(self))
    }

    fn server_hello(
        mut self,
        suite: CipherSuite,
        share: &[u8],
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        let entry = read_server_share(share)?;
        if self.retry_suite.is_some_and(|retried| retried != suite) {
            return Err(Error::IllegalParameter);
        }
        let index = self
            .shares
            .iter()
            .position(|share| share.private.group().code() == entry.group)
            .ok_or(Error::UnofferedGroup)?;
        let share = self.shares.swap_remove(index);
        self.shares.clear();
        let group = share.private.group();
        let shared = share.private.complete(entry.key_exchange)?;

        self.transcript.select(suite)?;
        self.transcript.add(encoded);
        let handshake =
            EarlySecret::new(suite, None).into_handshake_secret(Some(shared.as_bytes()))?;
        drop(shared);
        let hash = self.transcript.hash()?;
        let server = handshake.server_handshake_traffic_secret(&hash)?;
        let client = handshake.client_handshake_traffic_secret(&hash)?;
        cx.log("SERVER_HANDSHAKE_TRAFFIC_SECRET", server.as_bytes());
        cx.log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client.as_bytes());
        cx.read_key = Some(server.traffic_keys()?);
        if self.config.middlebox_compatibility() {
            cx.out.change_cipher_spec()?;
        }
        cx.out.set_keys(&client)?;
        cx.session.suite = Some(suite);
        cx.session.group = Some(group);
        let keys = Keys {
            handshake,
            client_finished: client.finished_key()?,
            server_finished: server.finished_key()?,
        };
        Ok(client_phase(WaitEncryptedExtensions {
            shared: Shared {
                config: self.config,
                offer: self.offer,
                transcript: self.transcript,
                keys,
            },
        }))
    }
}

fn client_phase(state: impl Into<State>) -> Phase {
    Phase::Client(state.into())
}

/// The handshake secret and the Finished keys of both sides.
struct Keys {
    handshake: HandshakeSecret,
    client_finished: FinishedKey,
    server_finished: FinishedKey,
}

/// What every state after the ServerHello carries.
struct Shared {
    config: Arc<ClientConfig>,
    offer: Offer,
    transcript: Transcript,
    keys: Keys,
}

pub(crate) struct WaitEncryptedExtensions {
    shared: Shared,
}

impl WaitEncryptedExtensions {
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let extensions = decode_encrypted_extensions(body)?;
        extensions.check_offered(&self.shared.offer.extensions, &[])?;
        if let Some(data) = extensions.get(ALPN) {
            let names = read_protocols(data)?;
            let [name] = names[..] else {
                return Err(Error::IllegalParameter);
            };
            if !self
                .shared
                .config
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
        if let Some(data) = extensions.get(SUPPORTED_GROUPS) {
            read_group_list(data)?;
        }
        self.shared.transcript.add(encoded);
        Ok(client_phase(WaitCertificateOrRequest {
            shared: self.shared,
        }))
    }
}

pub(crate) struct WaitCertificateOrRequest {
    shared: Shared,
}

impl WaitCertificateOrRequest {
    fn handle_request(mut self, body: &[u8], encoded: &[u8]) -> Result<Phase, Error> {
        let request = CertificateRequest::decode(body)?;
        if !request.context.is_empty() {
            return Err(Error::IllegalParameter);
        }
        let schemes = request
            .extensions
            .get(SIGNATURE_ALGORITHMS)
            .ok_or(Error::MissingExtension)?;
        let schemes = read_scheme_list(schemes)?.iter().collect();
        self.shared.transcript.add(encoded);
        Ok(client_phase(WaitCertificate {
            shared: self.shared,
            request: schemes,
        }))
    }
}

pub(crate) struct WaitCertificate {
    shared: Shared,
    /// The signature schemes the CertificateRequest named.
    request: CodeSet,
}

/// Handles the server's Certificate, with the schemes of the
/// CertificateRequest before it, if there was one.
fn certificate(
    mut shared: Shared,
    request: Option<CodeSet>,
    body: &[u8],
    encoded: &[u8],
    cx: &mut Context<'_>,
) -> Result<Phase, Error> {
    let message = CertificateMessage::decode(body)?;
    if !message.context.is_empty() {
        return Err(Error::IllegalParameter);
    }
    let mut chain = Vec::with_capacity(message.entries.len());
    for entry in &message.entries {
        entry
            .extensions
            .check_offered(&shared.offer.extensions, &[])?;
        chain.push(Certificate::from_der(entry.cert_data).map_err(|_| Error::BadCertificate)?);
    }
    // A server always sends a certificate (§4.4.2.4).
    let Some((end_entity, intermediates)) = chain.split_first() else {
        return Err(Error::DecodeError);
    };
    let key = end_entity
        .public_key()
        .map_err(|_| Error::UnsupportedCertificate)?;
    shared.config.verifier().verify(
        end_entity,
        intermediates,
        shared.config.server_name(),
        cx.now,
    )?;
    shared.transcript.add(encoded);
    Ok(client_phase(WaitCertificateVerify {
        shared,
        request,
        chain,
        key,
    }))
}

pub(crate) struct WaitCertificateVerify {
    shared: Shared,
    request: Option<CodeSet>,
    chain: Vec<Certificate>,
    key: PublicKey,
}

impl WaitCertificateVerify {
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let verify = CertificateVerify::decode(body)?;
        let scheme = SignatureScheme::from_code(verify.scheme)
            .filter(|scheme| self.shared.config.signature_schemes().contains(scheme))
            .ok_or(Error::UnofferedSignatureScheme)?;
        let hash = self.shared.transcript.hash()?;
        let content = certificate_verify_content(Signer::Server, hash.as_bytes());
        scheme.verify(&self.key, &content, verify.signature)?;
        self.shared.transcript.add(encoded);
        cx.session.peer_scheme = Some(scheme);
        cx.session.peer_certificates = self.chain;
        Ok(client_phase(WaitFinished {
            shared: self.shared,
            request: self.request,
        }))
    }
}

pub(crate) struct WaitFinished {
    shared: Shared,
    request: Option<CodeSet>,
}

impl WaitFinished {
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let Self {
            shared:
                Shared {
                    config,
                    mut transcript,
                    keys,
                    ..
                },
            request,
        } = self;
        keys.server_finished.verify(&transcript.hash()?, body)?;
        transcript.add(encoded);
        let hash = transcript.hash()?;
        let main = keys.handshake.into_main_secret()?;
        let server = main.server_application_traffic_secret(&hash)?;
        let client = main.client_application_traffic_secret(&hash)?;
        let exporter = main.exporter_secret(&hash)?;
        cx.log("EXPORTER_SECRET", exporter.as_bytes());
        cx.log("SERVER_TRAFFIC_SECRET_0", server.as_bytes());
        cx.read_key = Some(server.traffic_keys()?);

        if let Some(schemes) = request {
            let certified = config.certificate().and_then(|certified| {
                certified
                    .choose_scheme(config.signature_schemes(), |scheme| {
                        schemes.contains(scheme.code())
                    })
                    .map(|scheme| (certified, scheme))
            });
            let chain = certified.map_or(&[][..], |(certified, _)| certified.chain());
            let message = encode_certificate(chain.iter().map(Certificate::to_der))?;
            cx.out.handshake(&message);
            transcript.add(&message);
            if let Some((certified, scheme)) = certified {
                let content =
                    certificate_verify_content(Signer::Client, transcript.hash()?.as_bytes());
                let signature = scheme.sign(certified.key(), &content, cx.rng)?;
                let message = encode_certificate_verify(scheme.code(), &signature)?;
                cx.out.handshake(&message);
                transcript.add(&message);
                cx.session.local_scheme = Some(scheme);
            }
        }
        let verify_data = keys.client_finished.verify_data(&transcript.hash()?)?;
        cx.out.handshake(&encode_finished(verify_data.as_bytes())?);
        cx.log("CLIENT_TRAFFIC_SECRET_0", client.as_bytes());
        cx.out.set_keys(&client)?;
        Ok(Phase::Connected(Box::new(Traffic {
            read: server,
            write: client,
            exporter,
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
    ServerHello => WaitServerHello,
    EncryptedExtensions => WaitEncryptedExtensions,
    CertificateOrRequest => WaitCertificateOrRequest,
    Certificate => WaitCertificate,
    CertificateVerify => WaitCertificateVerify,
    Finished => WaitFinished
);
