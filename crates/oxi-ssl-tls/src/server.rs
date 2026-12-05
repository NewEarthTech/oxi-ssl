//! The server's handshake (RFC 9846 §4, Appendix A.2) as a state machine
//! whose states are types.
//!
//! ```text
//! start → WaitClientHello ─ClientHello→ WaitClientHello (retried), after HelloRetryRequest
//!   WaitClientHello ─ClientHello→ WaitClientCertificate, after ServerHello .. Finished with a CertificateRequest
//!   WaitClientHello ─ClientHello→ WaitClientFinished, after ServerHello .. Finished
//!   WaitClientCertificate ─Certificate (empty, optional)→ WaitClientFinished
//!   WaitClientCertificate ─Certificate→ WaitClientCertificateVerify
//!   WaitClientCertificateVerify ─CertificateVerify→ WaitClientFinished
//!   WaitClientFinished ─Finished→ connected
//! ```
//!
//! Each state takes only its own message: any other is
//! `unexpected_message`. The server negotiates only certificate-based
//! (EC)DHE and KEM handshakes: it passes over `pre_shared_key`, sends no
//! NewSessionTicket, and answers a ClientHello that offers early data with
//! a pre-shared key with a HelloRetryRequest, after which it drops the
//! 0-RTT records (§4.3.10). Early data offered without a pre-shared key
//! is passed over, since the client has no key for it.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_x509::Certificate;

use crate::codec::CodeSet;
use crate::config::{CertifiedKey, ClientAuth};
use crate::connection::{Context, Phase, Traffic};
use crate::extension::{
    self, ALPN, COOKIE, EARLY_DATA, Extensions, KEY_SHARE, KeyShareEntry, PRE_SHARED_KEY,
    PSK_KEY_EXCHANGE_MODES, SERVER_NAME, SIGNATURE_ALGORITHMS, SUPPORTED_GROUPS,
    SUPPORTED_VERSIONS, TLS13, offers_tls13, read_client_shares, read_cookie, read_group_list,
    read_protocols, read_scheme_list, read_server_name, write_protocols, write_u16_list,
};
use crate::group;
use crate::message::{
    CertificateMessage, CertificateVerify, ClientHello, HELLO_RETRY_RANDOM, encode,
    encode_certificate, encode_certificate_verify, encode_finished, encode_server_hello, kind,
};
use crate::signature::{Signer, certificate_verify_content};
use crate::{
    CipherSuite, EarlySecret, Error, ExporterSecret, FinishedKey, NamedGroup, ServerConfig,
    SignatureScheme, TrafficSecret, Transcript,
};

/// The server's handshake states, each named for the client message it
/// waits for.
pub(crate) enum State {
    ClientHello(Box<WaitClientHello>),
    Certificate(Box<WaitClientCertificate>),
    CertificateVerify(Box<WaitClientCertificateVerify>),
    Finished(Box<WaitClientFinished>),
}

/// A server waiting for its first ClientHello.
pub(crate) fn start(config: Arc<ServerConfig>) -> State {
    State::ClientHello(Box::new(WaitClientHello {
        config,
        retry: None,
    }))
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
            (Self::ClientHello(state), kind::CLIENT_HELLO) => state.handle(body, encoded, cx),
            (Self::Certificate(state), kind::CERTIFICATE) => state.handle(body, encoded, cx),
            (Self::CertificateVerify(state), kind::CERTIFICATE_VERIFY) => {
                state.handle(body, encoded, cx)
            }
            (Self::Finished(state), kind::FINISHED) => state.handle(body, encoded, cx),
            _ => Err(Error::UnexpectedMessage),
        }
    }
}

fn server_phase(state: impl Into<State>) -> Phase {
    Phase::Server(state.into())
}

/// What a HelloRetryRequest settled, which the second ClientHello must
/// keep.
struct Retry {
    suite: CipherSuite,
    group: NamedGroup,
    /// Whether the HelloRetryRequest asked for a share of `group`.
    asked_share: bool,
    cookie: Option<Vec<u8>>,
    random: [u8; 32],
    session_id: Vec<u8>,
    transcript: Transcript,
}

/// The parameters the server chose from one ClientHello.
struct Choice<'h> {
    suite: CipherSuite,
    group: NamedGroup,
    /// The client's share for `group`, if it sent one.
    share: Option<&'h [u8]>,
    certified: usize,
    /// The scheme the chosen certificate's CertificateVerify uses.
    scheme: SignatureScheme,
    alpn: Option<&'h [u8]>,
    server_name: Option<String>,
    /// Whether the client may send 0-RTT records: it offers early data with
    /// a pre-shared key (§4.3.10). Without a PSK it has no key for them,
    /// and the offer is passed over, as both oracles do.
    early_data: bool,
}

pub(crate) struct WaitClientHello {
    config: Arc<ServerConfig>,
    retry: Option<Retry>,
}

impl WaitClientHello {
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let hello = ClientHello::decode(body)?;
        let extensions = hello.extensions.as_ref().ok_or(Error::NoCommonVersion)?;
        let versions = extensions
            .get(SUPPORTED_VERSIONS)
            .ok_or(Error::NoCommonVersion)?;
        // With supported_versions present, legacy_version plays no part in
        // choosing the version (§4.3.1).
        if !offers_tls13(versions)? {
            return Err(Error::NoCommonVersion);
        }
        if hello.compression_methods != [0] {
            return Err(Error::InvalidLegacyField);
        }
        if extensions.contains(PRE_SHARED_KEY) {
            // The offer comes last (§4.3.11) and names its modes (§4.3.9),
            // though this server then passes over it.
            if extensions.last() != Some(PRE_SHARED_KEY) {
                return Err(Error::IllegalParameter);
            }
            if !extensions.contains(PSK_KEY_EXCHANGE_MODES) {
                return Err(Error::MissingExtension);
            }
        }
        let choice = choose(&self.config, &hello, extensions, self.retry.as_ref())?;
        match &self.retry {
            Some(retry) => {
                let cookie = extensions.get(COOKIE).map(read_cookie).transpose()?;
                let same_hello =
                    hello.random == retry.random && hello.session_id == retry.session_id;
                let shares = read_client_shares(extensions.get(KEY_SHARE).unwrap_or_default())?;
                let share_ok = !retry.asked_share
                    || (shares.len() == 1 && shares[0].group == retry.group.code());
                if !same_hello
                    || cookie != retry.cookie.as_deref()
                    || extensions.contains(EARLY_DATA)
                    || !share_ok
                {
                    return Err(Error::IllegalParameter);
                }
                if choice.share.is_none() {
                    return Err(Error::IllegalParameter);
                }
            }
            None => {
                if choice.share.is_none() || choice.early_data || self.config.hello_retry_cookie() {
                    return self.hello_retry_request(&hello, &choice, encoded, cx);
                }
            }
        }
        self.full_handshake(&hello, choice, encoded, cx)
    }

    fn hello_retry_request(
        self,
        hello: &ClientHello<'_>,
        choice: &Choice<'_>,
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        let asked_share = choice.share.is_none();
        // A HelloRetryRequest must change something: without a share to ask
        // for, it carries a cookie.
        let cookie = if self.config.hello_retry_cookie() || !asked_share {
            let mut cookie = alloc::vec![0u8; 32];
            cx.rng.fill_bytes(&mut cookie).map_err(|_| Error::Random)?;
            Some(cookie)
        } else {
            None
        };
        let mut transcript = Transcript::new();
        transcript.add(encoded);
        transcript.hello_retry_request(choice.suite)?;
        let retry_request = encode_server_hello(
            &HELLO_RETRY_RANDOM,
            hello.session_id,
            choice.suite.code(),
            |w| {
                extension::write(w, SUPPORTED_VERSIONS, |w| w.u16(TLS13));
                if asked_share {
                    extension::write(w, KEY_SHARE, |w| w.u16(choice.group.code()));
                }
                if let Some(cookie) = &cookie {
                    extension::write(w, COOKIE, |w| w.vec16(|w| w.bytes(cookie)));
                }
            },
        )?;
        cx.out.plaintext_handshake(&retry_request)?;
        transcript.add(&retry_request);
        if !hello.session_id.is_empty() {
            cx.out.change_cipher_spec()?;
        }
        cx.skip_early_data = choice.early_data;
        cx.session.hello_retried = true;
        Ok(server_phase(Self {
            config: self.config,
            retry: Some(Retry {
                suite: choice.suite,
                group: choice.group,
                asked_share,
                cookie,
                random: hello.random,
                session_id: hello.session_id.to_vec(),
                transcript,
            }),
        }))
    }

    fn full_handshake(
        self,
        hello: &ClientHello<'_>,
        choice: Choice<'_>,
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        let config = self.config;
        let mut transcript = self
            .retry
            .map_or_else(Transcript::new, |retry| retry.transcript);
        transcript.add(encoded);
        transcript.select(choice.suite)?;
        let client_share = choice.share.ok_or(Error::IllegalParameter)?;
        let (server_share, shared) = group::respond(choice.group, client_share, cx.rng)?;

        let mut random = [0u8; 32];
        cx.rng.fill_bytes(&mut random).map_err(|_| Error::Random)?;
        let server_hello =
            encode_server_hello(&random, hello.session_id, choice.suite.code(), |w| {
                extension::write(w, SUPPORTED_VERSIONS, |w| w.u16(TLS13));
                extension::write(w, KEY_SHARE, |w| {
                    w.u16(choice.group.code());
                    w.vec16(|w| w.bytes(&server_share));
                });
            })?;
        cx.out.plaintext_handshake(&server_hello)?;
        transcript.add(&server_hello);
        if !hello.session_id.is_empty() {
            cx.out.change_cipher_spec()?;
        }
        cx.session.client_random = hello.random;
        cx.session.suite = Some(choice.suite);
        cx.session.group = Some(choice.group);
        cx.session.alpn = choice.alpn.map(<[u8]>::to_vec);
        cx.session.server_name.clone_from(&choice.server_name);

        let handshake =
            EarlySecret::new(choice.suite, None).into_handshake_secret(Some(shared.as_bytes()))?;
        drop(shared);
        let hash = transcript.hash()?;
        let server = handshake.server_handshake_traffic_secret(&hash)?;
        let client = handshake.client_handshake_traffic_secret(&hash)?;
        cx.log("SERVER_HANDSHAKE_TRAFFIC_SECRET", server.as_bytes());
        cx.log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client.as_bytes());
        cx.out.set_keys(&server)?;
        cx.read_key = Some(client.traffic_keys()?);
        let client_finished = client.finished_key()?;
        let server_finished = server.finished_key()?;
        drop((client, server));

        let encrypted_extensions = encode(kind::ENCRYPTED_EXTENSIONS, |w| {
            w.vec16(|w| {
                if choice.server_name.is_some() {
                    extension::write(w, SERVER_NAME, |_| {});
                }
                if let Some(protocol) = choice.alpn {
                    extension::write(w, ALPN, |w| write_protocols(w, [protocol]));
                }
            });
        })?;
        send(cx, &mut transcript, &encrypted_extensions);

        let verifier = match config.client_auth() {
            ClientAuth::None => None,
            ClientAuth::Optional(verifier) => Some((Arc::clone(verifier), false)),
            ClientAuth::Required(verifier) => Some((Arc::clone(verifier), true)),
        };
        if verifier.is_some() {
            let request = encode(kind::CERTIFICATE_REQUEST, |w| {
                w.vec8(|_| {});
                w.vec16(|w| {
                    extension::write(w, SIGNATURE_ALGORITHMS, |w| {
                        write_u16_list(w, config.signature_schemes().iter().map(|s| s.code()));
                    });
                });
            })?;
            send(cx, &mut transcript, &request);
        }

        let certified: &CertifiedKey = &config.certificates()[choice.certified];
        let message = encode_certificate(certified.chain().iter().map(Certificate::to_der))?;
        send(cx, &mut transcript, &message);
        let scheme = choice.scheme;
        let content = certificate_verify_content(Signer::Server, transcript.hash()?.as_bytes());
        let signature = scheme.sign(certified.key(), &content, cx.rng)?;
        send(
            cx,
            &mut transcript,
            &encode_certificate_verify(scheme.code(), &signature)?,
        );
        cx.session.local_scheme = Some(scheme);
        let verify_data = server_finished.verify_data(&transcript.hash()?)?;
        send(
            cx,
            &mut transcript,
            &encode_finished(verify_data.as_bytes())?,
        );

        let hash = transcript.hash()?;
        let main = handshake.into_main_secret()?;
        let server_traffic = main.server_application_traffic_secret(&hash)?;
        let client_traffic = main.client_application_traffic_secret(&hash)?;
        let exporter = main.exporter_secret(&hash)?;
        cx.log("EXPORTER_SECRET", exporter.as_bytes());
        cx.log("SERVER_TRAFFIC_SECRET_0", server_traffic.as_bytes());
        cx.out.set_keys(&server_traffic)?;

        let finish = Finish {
            transcript,
            client_finished,
            client_traffic,
            server_traffic,
            exporter,
        };
        Ok(match verifier {
            Some((verifier, required)) => server_phase(WaitClientCertificate {
                finish,
                verifier,
                required,
                schemes: config.signature_schemes().to_vec(),
            }),
            None => server_phase(WaitClientFinished { finish }),
        })
    }
}

/// Queues `message` under the current write key and adds it to the
/// transcript.
fn send(cx: &mut Context<'_>, transcript: &mut Transcript, message: &[u8]) {
    cx.out.handshake(message);
    transcript.add(message);
}

/// Chooses the suite, group, certificate, and ALPN protocol for a
/// ClientHello, after a HelloRetryRequest keeping what it settled.
fn choose<'h>(
    config: &ServerConfig,
    hello: &ClientHello<'h>,
    extensions: &Extensions<'h>,
    retry: Option<&Retry>,
) -> Result<Choice<'h>, Error> {
    let suites: CodeSet = hello.cipher_suites.iter().collect();
    let suite = match retry {
        Some(retry) if suites.contains(retry.suite.code()) => retry.suite,
        Some(_) => return Err(Error::IllegalParameter),
        None => config
            .cipher_suites()
            .iter()
            .copied()
            .find(|suite| suites.contains(suite.code()))
            .ok_or(Error::NoCommonCipherSuite)?,
    };
    let schemes: CodeSet = read_scheme_list(
        extensions
            .get(SIGNATURE_ALGORITHMS)
            .ok_or(Error::MissingExtension)?,
    )?
    .iter()
    .collect();
    let groups: CodeSet = read_group_list(
        extensions
            .get(SUPPORTED_GROUPS)
            .ok_or(Error::MissingExtension)?,
    )?
    .iter()
    .collect();
    let shares = read_client_shares(extensions.get(KEY_SHARE).ok_or(Error::MissingExtension)?)?;
    check_shares(&shares, &groups)?;
    let share_for = |group: NamedGroup| {
        shares
            .iter()
            .find(|share| share.group == group.code())
            .map(|share| share.key_exchange)
    };
    let mutual: Vec<NamedGroup> = config
        .groups()
        .iter()
        .copied()
        .filter(|group| groups.contains(group.code()))
        .collect();
    let group = match retry {
        Some(retry) => retry.group,
        None => mutual
            .iter()
            .copied()
            .find(|&group| share_for(group).is_some())
            .or_else(|| mutual.first().copied())
            .ok_or(Error::NoCommonGroup)?,
    };
    let (certified, scheme) = config
        .certificates()
        .iter()
        .enumerate()
        .find_map(|(index, certified)| {
            certified
                .choose_scheme(config.signature_schemes(), |scheme| {
                    schemes.contains(scheme.code())
                })
                .map(|scheme| (index, scheme))
        })
        .ok_or(Error::NoCommonSignatureScheme)?;
    let alpn = match extensions.get(ALPN) {
        Some(data) if !config.alpn_protocols().is_empty() => {
            let offered = read_protocols(data)?;
            let chosen = config
                .alpn_protocols()
                .iter()
                .find_map(|protocol| offered.iter().copied().find(|name| *name == protocol))
                .ok_or(Error::NoApplicationProtocol)?;
            Some(chosen)
        }
        Some(data) => {
            read_protocols(data)?;
            None
        }
        None => None,
    };
    let server_name = extensions
        .get(SERVER_NAME)
        .map(read_server_name)
        .transpose()?
        .flatten()
        .map(|name| {
            core::str::from_utf8(name)
                .map(String::from)
                .map_err(|_| Error::IllegalParameter)
        })
        .transpose()?;
    Ok(Choice {
        suite,
        group,
        share: share_for(group),
        certified,
        scheme,
        alpn,
        server_name,
        early_data: extensions.contains(EARLY_DATA) && extensions.contains(PRE_SHARED_KEY),
    })
}

/// Checks a ClientHello's shares (§4.3.8): each for one of the client's
/// `groups`, and no group twice.
fn check_shares(shares: &[KeyShareEntry<'_>], groups: &CodeSet) -> Result<(), Error> {
    let mut seen = CodeSet::new();
    for share in shares {
        if !groups.contains(share.group) {
            return Err(Error::UnofferedGroup);
        }
        if !seen.insert(share.group) {
            return Err(Error::DuplicateKeyShare);
        }
    }
    Ok(())
}

/// What the server keeps to check the client's Finished and to start
/// application traffic.
struct Finish {
    transcript: Transcript,
    client_finished: FinishedKey,
    client_traffic: TrafficSecret,
    server_traffic: TrafficSecret,
    exporter: ExporterSecret,
}

pub(crate) struct WaitClientCertificate {
    finish: Finish,
    verifier: Arc<dyn crate::CertificateVerifier>,
    required: bool,
    /// The schemes the CertificateRequest named.
    schemes: Vec<SignatureScheme>,
}

impl WaitClientCertificate {
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let message = CertificateMessage::decode(body)?;
        if !message.context.is_empty() {
            return Err(Error::IllegalParameter);
        }
        let mut chain = Vec::with_capacity(message.entries.len());
        for entry in &message.entries {
            entry.extensions.check_offered(&[], &[])?;
            chain.push(Certificate::from_der(entry.cert_data).map_err(|_| Error::BadCertificate)?);
        }
        let Some((end_entity, intermediates)) = chain.split_first() else {
            // A client with no certificate to send (§4.4.2).
            if self.required {
                return Err(Error::CertificateRequired);
            }
            self.finish.transcript.add(encoded);
            return Ok(server_phase(WaitClientFinished {
                finish: self.finish,
            }));
        };
        let key = end_entity
            .public_key()
            .map_err(|_| Error::UnsupportedCertificate)?;
        self.verifier
            .verify(end_entity, intermediates, None, cx.now)?;
        self.finish.transcript.add(encoded);
        Ok(server_phase(WaitClientCertificateVerify {
            finish: self.finish,
            schemes: self.schemes,
            chain,
            key,
        }))
    }
}

pub(crate) struct WaitClientCertificateVerify {
    finish: Finish,
    schemes: Vec<SignatureScheme>,
    chain: Vec<Certificate>,
    key: PublicKey,
}

impl WaitClientCertificateVerify {
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let verify = CertificateVerify::decode(body)?;
        let scheme = SignatureScheme::from_code(verify.scheme)
            .filter(|scheme| self.schemes.contains(scheme))
            .ok_or(Error::UnofferedSignatureScheme)?;
        let hash = self.finish.transcript.hash()?;
        let content = certificate_verify_content(Signer::Client, hash.as_bytes());
        scheme.verify(&self.key, &content, verify.signature)?;
        self.finish.transcript.add(encoded);
        cx.session.peer_scheme = Some(scheme);
        cx.session.peer_certificates = self.chain;
        Ok(server_phase(WaitClientFinished {
            finish: self.finish,
        }))
    }
}

pub(crate) struct WaitClientFinished {
    finish: Finish,
}

impl WaitClientFinished {
    fn handle(self, body: &[u8], _encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let Finish {
            transcript,
            client_finished,
            client_traffic,
            server_traffic,
            exporter,
        } = self.finish;
        client_finished.verify(&transcript.hash()?, body)?;
        cx.log("CLIENT_TRAFFIC_SECRET_0", client_traffic.as_bytes());
        cx.read_key = Some(client_traffic.traffic_keys()?);
        Ok(Phase::Connected(Box::new(Traffic {
            read: client_traffic,
            write: server_traffic,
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
    ClientHello => WaitClientHello,
    Certificate => WaitClientCertificate,
    CertificateVerify => WaitClientCertificateVerify,
    Finished => WaitClientFinished
);
