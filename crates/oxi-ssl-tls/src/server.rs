//! The server's handshake (RFC 9846 §4, Appendix A.2) as a state machine
//! whose states are types.
//!
//! ```text
//! start → WaitClientHello ─ClientHello→ WaitClientHello (retried), after HelloRetryRequest
//!   WaitClientHello ─ClientHello→ WaitEndOfEarlyData, after ServerHello .. Finished taking 0-RTT data
//!   WaitClientHello ─ClientHello→ WaitClientCertificate, after ServerHello .. Finished with a CertificateRequest
//!   WaitClientHello ─ClientHello→ WaitClientFinished, after ServerHello .. Finished
//!   WaitEndOfEarlyData ─EndOfEarlyData→ WaitClientFinished
//!   WaitClientCertificate ─Certificate (empty, optional)→ WaitClientFinished
//!   WaitClientCertificate ─Certificate→ WaitClientCertificateVerify
//!   WaitClientCertificateVerify ─CertificateVerify→ WaitClientFinished
//!   WaitClientFinished ─Finished→ connected, after NewSessionTicket*
//! ```
//!
//! Each state takes only its own message: any other is
//! `unexpected_message`. A ClientHello that offers a ticket the server
//! sealed, still within its lifetime and of the chosen suite's hash, or
//! the identity of an external pre-shared key the server holds, with a
//! SHA-256 suite chosen, is resumed once its binder verifies (§4.3.11): the
//! server then sends no certificate and asks for none. A ticket the server
//! cannot open or use, or an identity it holds no key for, is passed over,
//! and the handshake is a full one; a server without a certificate takes
//! the first identity as a wrong key instead. 0-RTT data is taken
//! only with the first identity, the ticket's suite and ALPN protocol, a
//! fresh ticket age, and a ClientHello the anti-replay record has not
//! seen (§4.3.10, §8); otherwise the server skips it.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::Certificate;
use zeroize::Zeroizing;

use crate::codec::{CodeSet, U16List};
use crate::config::{CertifiedKey, ClientAuth, EXTERNAL_PSK_SUITE, MAX_RECORD_SIZE_LIMIT};
use crate::connection::{Context, EarlyData, EarlySkip, Phase, RecordWriter, Session, Traffic};
use crate::extension::{
    self, ALPN, CERTIFICATE_AUTHORITIES, COOKIE, EARLY_DATA, Extensions, KEY_SHARE, KeyShareEntry,
    MAX_FRAGMENT_LENGTH, OfferedPsks, POST_HANDSHAKE_AUTH, PRE_SHARED_KEY, PSK_KEY_EXCHANGE_MODES,
    PskModes, RECORD_SIZE_LIMIT, SERVER_NAME, SIGNATURE_ALGORITHMS, STATUS_REQUEST,
    SUPPORTED_GROUPS, SUPPORTED_VERSIONS, TLS12, TLS13, offers_tls13, read_client_shares,
    read_cookie, read_empty, read_group_list, read_max_fragment_length, read_offered_psks,
    read_protocols, read_psk_modes, read_record_size_limit, read_scheme_list, read_server_name,
    read_status_request, read_supported_versions, write_protocols,
};
use crate::group;
use crate::message::{
    CertificateMessage, CertificateVerify, ClientHello, HELLO_RETRY_RANDOM, NewSessionTicket,
    encode, encode_certificate, encode_certificate_request, encode_certificate_verify,
    encode_finished, encode_server_hello, kind,
};
use crate::resumption::{
    Cached, SESSION_ID_LEN, SessionState, TICKET_AGE_TOLERANCE, TicketIssuer, new_session_id,
};
use crate::signature::{Signer, certificate_verify_content};
use crate::tls12::server::psk_or_stand_in;
use crate::tls12::{self, FALLBACK_SCSV};
use crate::{
    CipherSuite, EarlySecret, Error, ExporterSecret, FinishedKey, MainSecret, NamedGroup,
    ProtocolVersion, PskKind, ServerConfig, SignatureScheme, TrafficSecret, Transcript, UnixTime,
};

/// The server's handshake states, each named for the client message it
/// waits for.
pub(crate) enum State {
    ClientHello(Box<WaitClientHello>),
    EndOfEarlyData(Box<WaitEndOfEarlyData>),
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
    /// Whether the server waits for its first ClientHello, before any
    /// HelloRetryRequest.
    pub(crate) fn awaits_first_hello(&self) -> bool {
        matches!(self, Self::ClientHello(state) if state.retry.is_none())
    }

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
            (Self::EndOfEarlyData(state), kind::END_OF_EARLY_DATA) => {
                state.handle(body, encoded, cx)
            }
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
    /// The client's `signature_algorithms`, and the list in its order.
    schemes: CodeSet,
    scheme_order: U16List<'h>,
    alpn: Option<&'h [u8]>,
    server_name: Option<String>,
    /// The modes of the client's `psk_key_exchange_modes`.
    modes: PskModes,
    /// Whether the client offers `early_data`.
    early_data: bool,
    post_handshake_auth: bool,
    /// The client's `record_size_limit`.
    record_size_limit: Option<u16>,
    /// The client's `max_fragment_length` code and length, which the
    /// server takes unless a `record_size_limit` came too (RFC 8449 §5).
    max_fragment_length: Option<(u8, usize)>,
    /// Whether the client asks for OCSP responses (RFC 6066 §8).
    status_request: bool,
}

/// The pre-shared key the server took from a ClientHello's offer.
enum ChosenPsk {
    /// A ticket the server sealed and opened.
    Ticket(SessionState),
    /// An external pre-shared key under `identity`, or the stand-in for an
    /// identity a server without a certificate holds no key for.
    External {
        key: Zeroizing<Vec<u8>>,
        identity: Vec<u8>,
    },
}

/// The pre-shared key the server resumes with, its binder not yet checked.
struct Resumed {
    /// Its place among the client's identities.
    index: usize,
    psk: ChosenPsk,
    /// Whether the handshake runs a key exchange (`psk_dhe_ke`) rather than
    /// none (`psk_ke`).
    dhe: bool,
}

impl Resumed {
    fn secret(&self) -> &[u8] {
        match &self.psk {
            ChosenPsk::Ticket(state) => state.psk.as_bytes(),
            ChosenPsk::External { key, .. } => key,
        }
    }

    /// Whose binder label the PSK takes (§7.1).
    fn kind(&self) -> PskKind {
        match &self.psk {
            ChosenPsk::Ticket(_) => PskKind::Resumption,
            ChosenPsk::External { .. } => PskKind::External,
        }
    }

    fn ticket(&self) -> Option<&SessionState> {
        match &self.psk {
            ChosenPsk::Ticket(state) => Some(state),
            ChosenPsk::External { .. } => None,
        }
    }
}

pub(crate) struct WaitClientHello {
    config: Arc<ServerConfig>,
    retry: Option<Retry>,
}

impl WaitClientHello {
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let hello = ClientHello::decode(body)?;
        let version = negotiate_version(&self.config, &hello)?;
        cx.session.version = Some(version);
        if version == ProtocolVersion::Tls12 {
            // A second ClientHello answers a HelloRetryRequest, which only
            // TLS 1.3 sends.
            if self.retry.is_some() {
                return Err(Error::IllegalParameter);
            }
            return tls12::server::respond(self.config, &hello, encoded, cx);
        }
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
        let offered = match extensions.get(PRE_SHARED_KEY) {
            Some(data) => {
                // The offer comes last (§4.3.11) and names its modes
                // (§4.3.9).
                if extensions.last() != Some(PRE_SHARED_KEY) {
                    return Err(Error::IllegalParameter);
                }
                if !extensions.contains(PSK_KEY_EXCHANGE_MODES) {
                    return Err(Error::MissingExtension);
                }
                Some(read_offered_psks(data)?)
            }
            None => None,
        };
        let choice = choose(
            &self.config,
            &hello,
            extensions,
            offered.as_ref(),
            self.retry.as_ref(),
        )?;
        self.config.check_name(choice.server_name.as_deref())?;
        // The authorities the client names (§4.2.4), which the server
        // reports and does not choose by, as OpenSSL's does.
        cx.session.requested_authorities = extensions
            .get(CERTIFICATE_AUTHORITIES)
            .map(crate::message::read_authorities_extension)
            .transpose()?;
        let resumed = match &offered {
            Some(offered) => find_psk(&self.config, offered, &choice, cx.now, cx.rng)?,
            None => None,
        };
        let needs_share = resumed.as_ref().is_none_or(|resumed| resumed.dhe);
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
                    || choice.early_data
                    || !share_ok
                {
                    return Err(Error::IllegalParameter);
                }
                if needs_share && choice.share.is_none() {
                    return Err(Error::IllegalParameter);
                }
            }
            None => {
                if (needs_share && choice.share.is_none()) || self.config.hello_retry_cookie() {
                    return self.hello_retry_request(&hello, &choice, needs_share, encoded, cx);
                }
            }
        }
        self.respond(&hello, choice, resumed, offered.as_ref(), encoded, cx)
    }

    fn hello_retry_request(
        self,
        hello: &ClientHello<'_>,
        choice: &Choice<'_>,
        needs_share: bool,
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        let asked_share = needs_share && choice.share.is_none();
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
        if choice.early_data {
            cx.early_skip = EarlySkip::AfterRetry(early_skip_budget(&self.config));
            cx.session.early_data = EarlyData::Rejected;
        }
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

    /// Answers a ClientHello with ServerHello through Finished: a full
    /// handshake, or the resumption of `resumed` once its binder verifies.
    fn respond(
        self,
        hello: &ClientHello<'_>,
        choice: Choice<'_>,
        resumed: Option<Resumed>,
        offered: Option<&OfferedPsks<'_>>,
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        let config = self.config;
        let first_hello = self.retry.is_none();
        let mut transcript = self
            .retry
            .map_or_else(Transcript::new, |retry| retry.transcript);
        transcript.select(choice.suite)?;
        // The binder of the one PSK chosen (§4.3.11), over the ClientHello
        // cut before its binders (§4.3.11.2).
        let early = match (&resumed, offered) {
            (Some(resumed), Some(offered)) => {
                let cut = encoded
                    .len()
                    .checked_sub(offered.binders_len)
                    .ok_or(Error::DecodeError)?;
                let partial = transcript.hash_with(&encoded[..cut])?;
                let early = EarlySecret::new(choice.suite, Some(resumed.secret()));
                let binder = offered
                    .binders
                    .get(resumed.index)
                    .ok_or(Error::IllegalParameter)?;
                early
                    .binder_key(resumed.kind())?
                    .finished_key()?
                    .verify(&partial, binder)?;
                early
            }
            _ => EarlySecret::new(choice.suite, None),
        };
        transcript.add(encoded);
        // A full handshake picks its certificate before anything is sent,
        // by the client's server_name, then its signature_algorithms.
        let certificate = match &resumed {
            Some(_) => None,
            None => {
                let chosen = config.certificates_for(choice.server_name.as_deref())?;
                let preference = config.signature_schemes();
                let pool: Vec<&CertifiedKey> = match config.extended() {
                    Some(extended) => {
                        let groups: Option<CodeSet> = hello
                            .extensions
                            .as_ref()
                            .and_then(|extensions| extensions.get(SUPPORTED_GROUPS))
                            .and_then(|data| read_group_list(data).ok())
                            .map(|list| list.iter().collect());
                        let shared = crate::chain_check::shared_schemes(
                            choice.scheme_order.iter(),
                            preference,
                            true,
                        );
                        let offer = crate::chain_check::Offer {
                            tls13: true,
                            schemes: &shared,
                            cert_schemes: &choice.schemes,
                            groups: groups.as_ref(),
                            authorities: None,
                            certificate_types: None,
                            strict: config.strict(),
                        };
                        let valid = extended.select(&offer)?;
                        if valid.is_empty() {
                            return Err(Error::NoCertificate);
                        }
                        valid
                            .into_iter()
                            .map(|index| extended.certificates[index].certified())
                            .collect()
                    }
                    None => chosen.candidates.iter().collect(),
                };
                let candidates = crate::config::by_client_order(
                    &pool,
                    |certified| {
                        certified
                            .schemes()
                            .iter()
                            .filter(|scheme| preference.contains(scheme))
                            .map(|scheme| scheme.code())
                            .collect()
                    },
                    choice.scheme_order,
                );
                let by_server = config.others_by_server();
                let (certified, scheme) = candidates
                    .into_iter()
                    .find_map(|certified| {
                        let scheme = if by_server {
                            certified.choose_scheme(preference, |scheme| {
                                choice.schemes.contains(scheme.code())
                            })
                        } else {
                            certified.choose_scheme_by_peer(preference, choice.scheme_order.iter())
                        };
                        scheme.map(|scheme| (certified, scheme))
                    })
                    .ok_or(Error::NoCommonSignatureScheme)?;
                Some((certified, scheme, chosen.by_name))
            }
        };
        let acknowledge_name = match &certificate {
            Some((_, _, by_name)) => *by_name,
            None => config
                .certificates_for(choice.server_name.as_deref())
                .is_ok_and(|chosen| chosen.by_name),
        };
        let early_accepted = first_hello
            && choice.early_data
            && resumed.as_ref().is_some_and(|resumed| {
                takes_early_data(&config, resumed, &choice, offered, cx.now)
            });

        let hash = transcript.hash()?;
        cx.session.client_random = hello.random;
        if early_accepted {
            let exporter = early.early_exporter_secret(&hash)?;
            cx.log("EARLY_EXPORTER_SECRET", exporter.as_bytes());
            cx.session.early_exporter = Some(exporter);
        }
        let early_traffic = match early_accepted {
            true => {
                let secret = early.client_early_traffic_secret(&hash)?;
                cx.log("CLIENT_EARLY_TRAFFIC_SECRET", secret.as_bytes());
                Some(secret)
            }
            false => None,
        };
        let dhe = resumed.as_ref().is_none_or(|resumed| resumed.dhe);
        let exchange = match (dhe, choice.share) {
            (true, Some(client_share)) => Some(group::respond(choice.group, client_share, cx.rng)?),
            (true, None) => return Err(Error::IllegalParameter),
            (false, _) => None,
        };

        let mut random = [0u8; 32];
        cx.rng.fill_bytes(&mut random).map_err(|_| Error::Random)?;
        let server_hello =
            encode_server_hello(&random, hello.session_id, choice.suite.code(), |w| {
                extension::write(w, SUPPORTED_VERSIONS, |w| w.u16(TLS13));
                if let Some((server_share, _)) = &exchange {
                    extension::write(w, KEY_SHARE, |w| {
                        w.u16(choice.group.code());
                        w.vec16(|w| w.bytes(server_share));
                    });
                }
                if let Some(resumed) = &resumed {
                    extension::write(w, PRE_SHARED_KEY, |w| w.u16(resumed.index as u16));
                }
            })?;
        // An agreed `max_fragment_length` holds every record from the
        // ServerHello on (RFC 6066 §4).
        if let Some((_, len)) = choice.max_fragment_length {
            cx.out.set_fragment_limit(len);
        }
        cx.out.plaintext_handshake(&server_hello)?;
        transcript.add(&server_hello);
        if !hello.session_id.is_empty() {
            cx.out.change_cipher_spec()?;
        }
        let group = exchange.as_ref().map(|_| choice.group);
        record_session(cx.session, hello, &choice, group, resumed.as_ref());
        // After a HelloRetryRequest the status stays as that set it.
        if choice.early_data {
            cx.session.early_data = if early_accepted {
                EarlyData::Accepted
            } else {
                EarlyData::Rejected
            };
        }

        let handshake =
            early.into_handshake_secret(exchange.as_ref().map(|(_, shared)| shared.as_bytes()))?;
        drop(exchange);
        let hash = transcript.hash()?;
        let server = handshake.server_handshake_traffic_secret(&hash)?;
        let client = handshake.client_handshake_traffic_secret(&hash)?;
        cx.log("SERVER_HANDSHAKE_TRAFFIC_SECRET", server.as_bytes());
        // Under 0-RTT data the client's handshake secret is logged when
        // its EndOfEarlyData brings the key into use, as OpenSSL's server
        // logs it, so a handshake that fails in the 0-RTT data logs none.
        if !early_accepted {
            cx.log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client.as_bytes());
        }
        cx.out.set_keys(&server)?;
        // The client's limit holds every protected record from here on
        // (RFC 8449 §4), and the server answers with its own.
        cx.out.set_record_limit(
            choice
                .record_size_limit
                .map(|limit| usize::from(limit.min(MAX_RECORD_SIZE_LIMIT))),
        );
        let own_limit = choice
            .record_size_limit
            .map(|_| config.record_size_limit().unwrap_or(MAX_RECORD_SIZE_LIMIT));
        let client_finished = client.finished_key()?;
        let server_finished = server.finished_key()?;
        drop(server);

        let encrypted_extensions = encode(kind::ENCRYPTED_EXTENSIONS, |w| {
            w.vec16(|w| {
                if acknowledge_name {
                    extension::write(w, SERVER_NAME, |_| {});
                }
                if let Some(protocol) = choice.alpn {
                    extension::write(w, ALPN, |w| write_protocols(w, [protocol]));
                }
                if let Some(limit) = own_limit {
                    extension::write(w, RECORD_SIZE_LIMIT, |w| w.u16(limit));
                }
                if let Some((code, _)) = choice.max_fragment_length {
                    extension::write(w, MAX_FRAGMENT_LENGTH, |w| w.u8(code));
                }
                if early_accepted {
                    extension::write(w, EARLY_DATA, |_| {});
                }
            });
        })?;
        send(cx, &mut transcript, &encrypted_extensions);

        let verifier = match (config.client_auth(), &certificate) {
            (_, None) | (ClientAuth::None, _) => None,
            (ClientAuth::Optional(verifier), _) => Some((Arc::clone(verifier), false)),
            (ClientAuth::Required(verifier), _) => Some((Arc::clone(verifier), true)),
        };
        if verifier.is_some() {
            let request = encode_certificate_request(
                &[],
                config.requested_schemes().iter().map(|s| s.code()),
                config.certificate_authorities(),
            )?;
            send(cx, &mut transcript, &request);
        }
        if let Some((certified, scheme, _)) = certificate {
            let ocsp = match choice.status_request {
                true => config.ocsp_responses(certified.chain(), ProtocolVersion::Tls13),
                false => Vec::new(),
            };
            send_certificate(cx, &mut transcript, certified, &ocsp, scheme)?;
        }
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
            config: Arc::clone(&config),
            transcript,
            client_finished,
            client_traffic,
            server_traffic,
            exporter,
            main,
        };
        let read_limit = own_limit.map(usize::from);
        // The client learns of an agreed `max_fragment_length` from the
        // EncryptedExtensions, so its 0-RTT records are not held to it.
        let read_fragment_limit = choice.max_fragment_length.map(|(_, len)| len);
        if let Some(early_traffic) = early_traffic {
            cx.read_key = Some(early_traffic.traffic_keys()?);
            let allowed = resumed
                .as_ref()
                .and_then(Resumed::ticket)
                .map_or(0, |state| state.max_early_data);
            let allowed = allowed
                .min(config.max_early_data())
                .min(config.recv_max_early_data());
            cx.session.early_open = true;
            cx.session.early_data_left = usize::try_from(allowed).unwrap_or(usize::MAX);
            return Ok(server_phase(WaitEndOfEarlyData {
                finish,
                client_handshake: client,
                read_limit,
                read_fragment_limit,
            }));
        }
        cx.read_key = Some(client.traffic_keys()?);
        cx.read_limit = read_limit;
        cx.read_fragment_limit = read_fragment_limit;
        drop(client);
        if choice.early_data && first_hello {
            cx.early_skip = EarlySkip::Trial(early_skip_budget(&config));
        }
        Ok(match verifier {
            Some((verifier, required)) => server_phase(WaitClientCertificate {
                finish,
                verifier,
                required,
                schemes: config.requested_schemes().to_vec(),
            }),
            None => server_phase(WaitClientFinished { finish }),
        })
    }
}

/// The version for a ClientHello: the highest both sides take. A
/// ClientHello with `supported_versions` offers what it lists, and one
/// without offers TLS 1.2 when its `legacy_version` is 0x0303 or more
/// (§4.3.1, RFC 5246 Appendix E.1).
///
/// # Errors
///
/// [`Error::NoCommonVersion`] when the sides share none, and
/// [`Error::InappropriateFallback`] for a client that offers
/// `TLS_FALLBACK_SCSV` and less than the server's highest version (RFC
/// 7507 §3).
fn negotiate_version(
    config: &ServerConfig,
    hello: &ClientHello<'_>,
) -> Result<ProtocolVersion, Error> {
    let listed = hello
        .extensions
        .as_ref()
        .and_then(|extensions| extensions.get(SUPPORTED_VERSIONS))
        .map(read_supported_versions)
        .transpose()?;
    let (tls13, tls12) = match listed {
        Some(versions) => (
            versions.iter().any(|version| version == TLS13),
            versions.iter().any(|version| version == TLS12),
        ),
        None => (false, hello.legacy_version >= TLS12),
    };
    if tls13 && config.offers(ProtocolVersion::Tls13) {
        return Ok(ProtocolVersion::Tls13);
    }
    if !(tls12 && config.offers(ProtocolVersion::Tls12)) {
        return Err(Error::NoCommonVersion);
    }
    let fallback = hello.cipher_suites.iter().any(|code| code == FALLBACK_SCSV);
    if fallback && !tls13 && config.offers(ProtocolVersion::Tls13) {
        return Err(Error::InappropriateFallback);
    }
    Ok(ProtocolVersion::Tls12)
}

/// Records what the ServerHello settled in the connection's session.
fn record_session(
    session: &mut Session,
    hello: &ClientHello<'_>,
    choice: &Choice<'_>,
    group: Option<NamedGroup>,
    resumed: Option<&Resumed>,
) {
    session.client_random = hello.random;
    session.suite = Some(choice.suite);
    session.version = Some(ProtocolVersion::Tls13);
    session.group = group;
    session.alpn = choice.alpn.map(<[u8]>::to_vec);
    session.server_name.clone_from(&choice.server_name);
    session.psk_modes = choice.modes;
    session.post_handshake_auth = choice.post_handshake_auth;
    session.resumed = resumed.is_some();
    match resumed.map(|resumed| &resumed.psk) {
        Some(ChosenPsk::Ticket(state)) => {
            session.origin_group = state.group;
            session.peer_certificates.clone_from(&state.client_chain);
        }
        Some(ChosenPsk::External { identity, .. }) => {
            session.origin_group = group;
            session.psk_identity = Some(identity.clone());
        }
        None => session.origin_group = group,
    }
}

/// Queues `message` under the current write key and adds it to the
/// transcript.
fn send(cx: &mut Context<'_>, transcript: &mut Transcript, message: &[u8]) {
    cx.out.handshake(message);
    transcript.add(message);
}

/// Sends the server's Certificate, with the OCSP responses `ocsp` staples
/// to its entries, and its CertificateVerify.
fn send_certificate(
    cx: &mut Context<'_>,
    transcript: &mut Transcript,
    certified: &CertifiedKey,
    ocsp: &[Option<Vec<u8>>],
    scheme: SignatureScheme,
) -> Result<(), Error> {
    let message = encode_certificate(&[], certified.chain().iter().map(Certificate::to_der), ocsp)?;
    send(cx, transcript, &message);
    let content = certificate_verify_content(Signer::Server, transcript.hash()?.as_bytes());
    let signature = scheme.sign(certified.key(), &content, cx.rng)?;
    send(
        cx,
        transcript,
        &encode_certificate_verify(scheme.code(), &signature)?,
    );
    cx.session.local_scheme = Some(scheme);
    Ok(())
}

/// How many of a ClientHello's identities a server tries to open. Opening
/// one costs about a microsecond, and a ClientHello can carry 788 of them
/// with their binders, so the bound keeps a hostile ClientHello near the
/// cost of a normal one; a client that offers more passes them over, as
/// unknown PSKs (§4.3.11). oxi-ssl's client and OpenSSL's offer one
/// ticket.
const MAX_IDENTITIES_TRIED: usize = 8;

/// The first pre-shared key among the client's identities that the server
/// can resume with, in a mode both sides take: an external key it holds,
/// when the chosen suite has its hash; or a ticket it issued, within its
/// lifetime, of the chosen suite's hash, with a post-quantum group when the
/// session it came from had one, and with a client certificate when the
/// server requires one. Unknown and unusable identities are passed over
/// (§4.3.11), and so is every one after the first [`MAX_IDENTITIES_TRIED`];
/// no binder is checked here.
///
/// A server without a certificate has no full handshake to fall back on,
/// so when nothing answers it takes the first identity as an external key
/// under the chosen suite and draws a stand-in for it, as TLS 1.2 does for
/// an unknown identity (RFC 4279 §2): its binder fails as a wrong key's
/// does, and so does that of a key of another hash, as OpenSSL 4.1.1's
/// server fails both with `decrypt_error`. An external key is drawn
/// through the same [`psk_or_stand_in`], so that a known and an unknown
/// identity cost the same.
///
/// # Errors
///
/// [`Error::Random`] when `rng` fails.
fn find_psk(
    config: &ServerConfig,
    offered: &OfferedPsks<'_>,
    choice: &Choice<'_>,
    now: UnixTime,
    rng: &mut dyn Rng,
) -> Result<Option<Resumed>, Error> {
    let ke = choice.modes.ke && config.psk_ke();
    let dhe = match (choice.modes.dhe, ke) {
        (true, true) => !config.prefer_psk_ke(),
        (true, false) => true,
        (false, true) => false,
        (false, false) => return Ok(None),
    };
    let requires_client = matches!(config.client_auth(), ClientAuth::Required(_));
    let external = |index: usize, identity: &[u8], rng: &mut dyn Rng| -> Result<_, Error> {
        let key = psk_or_stand_in(config, config.tls13_psk_for(identity), rng)?;
        let identity = identity.to_vec();
        let psk = ChosenPsk::External { key, identity };
        Ok(Some(Resumed { index, psk, dhe }))
    };
    for (index, identity) in offered
        .identities
        .iter()
        .take(MAX_IDENTITIES_TRIED)
        .enumerate()
    {
        if let Some(psk) = config.tls13_psk_for(identity.identity) {
            if psk.suite().hash() == choice.suite.hash() {
                return external(index, identity.identity, rng);
            }
            continue;
        }
        let Some(state) = ticket_session(config, identity.identity, now) else {
            continue;
        };
        let hash_ok = state.suite.hash() == choice.suite.hash();
        let group_ok = !dhe
            || !state.group.is_some_and(NamedGroup::is_post_quantum)
            || choice.group.is_post_quantum();
        let client_ok = !requires_client || !state.client_chain.is_empty();
        if hash_ok && group_ok && client_ok {
            let psk = ChosenPsk::Ticket(state);
            return Ok(Some(Resumed { index, psk, dhe }));
        }
    }
    match offered.identities.first() {
        Some(first) if !config.certified() => external(0, first.identity, rng),
        _ => Ok(None),
    }
}

/// The session of a ticket the server issued and can still resume: a
/// stateful ticket, an identity of exactly the 32 bytes of a session ID,
/// names a TLS 1.3 session in the session cache, and any other identity
/// is opened as a sealed ticket. A ticket of another server, or one whose
/// session has left the cache or outlived its lifetime, gives `None`.
///
/// A server that takes 0-RTT data resumes each ticket once (§8.1), as
/// OpenSSL's server does with anti-replay on, whether or not the
/// ClientHello offers 0-RTT data or has it taken: it takes a stateful
/// ticket's session out of the cache as it finds it, and asks its
/// [`AntiReplay`](crate::AntiReplay) record whether a sealed ticket, which
/// opens wherever its key is held, is new. The record names a sealed
/// ticket by its first 32 bytes, its key's name and the nonce it was sealed
/// under, and keeps it until the ticket expires.
pub(crate) fn ticket_session(
    config: &ServerConfig,
    identity: &[u8],
    now: UnixTime,
) -> Option<SessionState> {
    if let Ok(id) = <[u8; SESSION_ID_LEN]>::try_from(identity) {
        let cache = config.session_cache()?;
        let Cached::Tls13(state) = cache.get(&id, now)? else {
            return None;
        };
        // Only a TLS 1.3 session goes, so that a TLS 1.2 session ID offered
        // as a ticket cannot push its session out.
        if config.takes_early_data() {
            cache.remove(&id);
        }
        return Some(state);
    }
    let state = SessionState::open(config.ticket_openers()?, identity)?;
    if !state.is_valid_at(now) {
        return None;
    }
    if config.takes_early_data() {
        let name = identity.first_chunk::<SESSION_ID_LEN>()?;
        let expires = UnixTime(state.issued.0.saturating_add(u64::from(state.lifetime)));
        if !config.anti_replay()?.first_use(name, expires, now) {
            return None;
        }
    }
    Some(state)
}

/// Whether the server takes the 0-RTT data of a resumed ClientHello
/// (§4.3.10, §8): it is the first identity, the server takes 0-RTT data and
/// the ticket allows it, the suite and ALPN protocol are the ticket's, and
/// the ticket age the client reports is within [`TICKET_AGE_TOLERANCE`] of
/// the one the server measures. The ticket was used up as it was found
/// ([`ticket_session`]), so no replay of the ClientHello resumes.
fn takes_early_data(
    config: &ServerConfig,
    resumed: &Resumed,
    choice: &Choice<'_>,
    offered: Option<&OfferedPsks<'_>>,
    now: UnixTime,
) -> bool {
    let Some(state) = resumed.ticket() else {
        return false;
    };
    let Some(identity) = offered.and_then(|offered| offered.identities.first()) else {
        return false;
    };
    let client_age = u64::from(identity.obfuscated_ticket_age.wrapping_sub(state.age_add));
    let server_age = now.0.saturating_sub(state.issued.0).saturating_mul(1000);
    let fresh = server_age.abs_diff(client_age) <= TICKET_AGE_TOLERANCE * 1000;
    resumed.index == 0
        && config.takes_early_data()
        && state.max_early_data > 0
        && state.suite == choice.suite
        && state.alpn.as_deref() == choice.alpn
        && fresh
}

/// Chooses the suite, group, and ALPN protocol for a ClientHello, after a
/// HelloRetryRequest keeping what it settled, and reads the extensions the
/// handshake goes on with.
fn choose<'h>(
    config: &ServerConfig,
    hello: &ClientHello<'h>,
    extensions: &Extensions<'h>,
    offered: Option<&OfferedPsks<'_>>,
    retry: Option<&Retry>,
) -> Result<Choice<'h>, Error> {
    let suites: CodeSet = hello.cipher_suites.iter().collect();
    let suite = match retry {
        Some(retry) if suites.contains(retry.suite.code()) => retry.suite,
        Some(_) => return Err(Error::IllegalParameter),
        // A server without a certificate runs on its external keys; with
        // keys of both versions, whose hash is SHA-256 here, it puts the
        // SHA-256 suites first, as OpenSSL's server does with `-psk`.
        None => {
            let mut ordered = crate::config::in_order(
                config.cipher_suites(),
                |suite| suite.code(),
                hello.cipher_suites.iter(),
                config.suite_by_server(),
            );
            let chacha = CipherSuite::ChaCha20Poly1305Sha256;
            if config.prioritize_chacha()
                && hello.cipher_suites.iter().next() == Some(chacha.code())
            {
                ordered.sort_by_key(|&suite| suite != chacha);
            }
            if config.prefers_sha256() {
                ordered.sort_by_key(|suite| suite.hash() != EXTERNAL_PSK_SUITE.hash());
            }
            // The library's default order (ADR 0011) gives way to an
            // external key the client offers and the server holds: the
            // suites of its hash go first, so that a SHA-384 key runs
            // under a server that would choose ChaCha20-Poly1305, and one
            // without a certificate serves at all. An order or suites a
            // caller chose hold, and the server picks its suite before the
            // key, as OpenSSL's does.
            let held = offered.and_then(|offered| {
                offered
                    .identities
                    .iter()
                    .take(MAX_IDENTITIES_TRIED)
                    .find_map(|identity| config.tls13_psk_for(identity.identity))
            });
            if let Some(psk) = held.filter(|_| config.default_order()) {
                let hash = psk.suite().hash();
                ordered.sort_by_key(|suite| suite.hash() != hash);
            }
            ordered.first().copied().ok_or(Error::NoCommonCipherSuite)?
        }
    };
    let scheme_order = read_scheme_list(
        extensions
            .get(SIGNATURE_ALGORITHMS)
            .ok_or(Error::MissingExtension)?,
    )?;
    let schemes: CodeSet = scheme_order.iter().collect();
    let listed = read_group_list(
        extensions
            .get(SUPPORTED_GROUPS)
            .ok_or(Error::MissingExtension)?,
    )?;
    let groups: CodeSet = listed.iter().collect();
    let shares = read_client_shares(extensions.get(KEY_SHARE).ok_or(Error::MissingExtension)?)?;
    check_shares(&shares, &groups)?;
    let share_for = |group: NamedGroup| {
        shares
            .iter()
            .find(|share| share.group == group.code())
            .map(|share| share.key_exchange)
    };
    let group = match retry {
        Some(retry) => retry.group,
        None => choose_group(
            config,
            listed.iter(),
            &groups,
            &shares,
            config.others_by_server(),
        )?,
    };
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
    let modes = extensions
        .get(PSK_KEY_EXCHANGE_MODES)
        .map(read_psk_modes)
        .transpose()?
        .unwrap_or_default();
    let early_data = extensions.get(EARLY_DATA).map(read_empty).transpose()?;
    let post_handshake_auth = extensions
        .get(POST_HANDSHAKE_AUTH)
        .map(read_empty)
        .transpose()?;
    let record_size_limit = extensions
        .get(RECORD_SIZE_LIMIT)
        .map(read_record_size_limit)
        .transpose()?;
    let max_fragment_length = extensions
        .get(MAX_FRAGMENT_LENGTH)
        .map(read_max_fragment_length)
        .transpose()?
        .filter(|_| record_size_limit.is_none());
    let status_request = extensions
        .get(STATUS_REQUEST)
        .map(read_status_request)
        .transpose()?
        .unwrap_or(false);
    Ok(Choice {
        suite,
        group,
        share: share_for(group),
        schemes,
        scheme_order,
        alpn,
        server_name,
        modes,
        early_data: early_data.is_some(),
        post_handshake_auth: post_handshake_auth.is_some(),
        record_size_limit,
        max_fragment_length,
        status_request,
    })
}

/// The group to answer a first ClientHello with, as OpenSSL 4.1.1's server
/// picks it by default (SSL_CTX_set1_groups_list(3)): the server's first
/// tuple that holds a group the client `listed`, then within that tuple
/// the client's first share, or, when it sent none there, the client's
/// first listed group, which a HelloRetryRequest asks a share for. A share
/// in a weaker tuple never wins over a stronger group the client lists.
/// The client's shares are each for a listed group ([`check_shares`]).
/// In the server's order (`by_server`, `s_server -serverpref`), the
/// tuple's first group the client sent a share for, or else its first the
/// client listed.
fn choose_group(
    config: &ServerConfig,
    listed: impl Iterator<Item = u16>,
    groups: &CodeSet,
    shares: &[KeyShareEntry<'_>],
    by_server: bool,
) -> Result<NamedGroup, Error> {
    let tuple = config
        .group_tuples()
        .find(|tuple| tuple.iter().any(|group| groups.contains(group.code())))
        .ok_or(Error::NoCommonGroup)?;
    if by_server {
        let shared = |group: &&NamedGroup| shares.iter().any(|share| share.group == group.code());
        return tuple
            .iter()
            .find(shared)
            .or_else(|| tuple.iter().find(|group| groups.contains(group.code())))
            .copied()
            .ok_or(Error::NoCommonGroup);
    }
    let in_tuple = |code: u16| tuple.iter().copied().find(|group| group.code() == code);
    shares
        .iter()
        .find_map(|share| in_tuple(share.group))
        .or_else(|| listed.into_iter().find_map(in_tuple))
        .ok_or(Error::NoCommonGroup)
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

/// How much refused 0-RTT data a server skips: its records' lengths less
/// their tags, up to its `recv_max_early_data` and the 104 bytes OpenSSL's
/// server skips beyond it for padding and content types, measured against
/// 4.1.1; none at all when that limit is 0.
fn early_skip_budget(config: &ServerConfig) -> usize {
    match usize::try_from(config.recv_max_early_data()) {
        Ok(0) => 0,
        Ok(limit) => limit.saturating_add(EARLY_SKIP_ALLOWANCE),
        Err(_) => usize::MAX,
    }
}

/// The refused 0-RTT bytes skipped beyond `recv_max_early_data`.
const EARLY_SKIP_ALLOWANCE: usize = 104;

/// Sends `count` NewSessionTickets (§4.7.1) under the current write key,
/// each with the next nonce of the connection and a fresh
/// `ticket_age_add`, when the server issues tickets and kept the
/// resumption secret, which it does only for a client whose
/// `psk_key_exchange_modes` names a mode the server takes. A sealed ticket
/// that would be too long for its field, which a long client certificate
/// chain makes, is not sent; a stateful ticket is the new session ID its
/// session is kept under in the cache.
///
/// # Errors
///
/// [`Error::Random`] when `rng` fails, and
/// [`Error::SessionIdUnavailable`] when no session ID is free.
pub(crate) fn send_tickets(
    config: &ServerConfig,
    session: &mut Session,
    traffic: &mut Traffic,
    count: usize,
    rng: &mut dyn Rng,
    now: UnixTime,
    out: &mut RecordWriter,
) -> Result<(), Error> {
    let (Some(issuer), Some(resumption), Some(suite)) = (
        config.ticket_issuer(),
        traffic.resumption.as_ref(),
        session.suite,
    ) else {
        return Ok(());
    };
    for _ in 0..count {
        let nonce = traffic.next_ticket.to_be_bytes();
        traffic.next_ticket += 1;
        let mut age_add = [0u8; 4];
        rng.fill_bytes(&mut age_add).map_err(|_| Error::Random)?;
        let state = SessionState {
            suite,
            psk: resumption.ticket_psk(&nonce)?,
            issued: now,
            lifetime: config.ticket_lifetime(),
            age_add: u32::from_be_bytes(age_add),
            max_early_data: config.max_early_data(),
            group: session.origin_group,
            alpn: session.alpn.clone(),
            client_chain: session.peer_certificates.clone(),
        };
        let (lifetime, age_add, max_early_data) =
            (state.lifetime, state.age_add, state.max_early_data);
        let ticket = match &issuer {
            TicketIssuer::Sealed(keys) => match state.seal(keys, rng) {
                Ok(ticket) => ticket,
                Err(Error::InvalidConfig) => break,
                Err(error) => return Err(error),
            },
            TicketIssuer::Stateful(cache) => {
                // The tickets before one that finds no ID go out before
                // the alert, as OpenSSL's do.
                let id = match new_session_id(config.session_id_prefix(), *cache, rng) {
                    Ok(id) => id,
                    Err(error) => {
                        out.flush()?;
                        return Err(error);
                    }
                };
                cache.put(id, Cached::Tls13(state));
                session.cached_id = Some(id);
                id.to_vec()
            }
        };
        let message = NewSessionTicket {
            lifetime,
            age_add,
            nonce: &nonce,
            ticket: &ticket,
            max_early_data: (max_early_data > 0).then_some(max_early_data),
        }
        .encode()?;
        out.handshake(&message);
    }
    out.flush()
}

/// What the server keeps to check the client's Finished, to start
/// application traffic, and to derive the resumption secret.
struct Finish {
    config: Arc<ServerConfig>,
    transcript: Transcript,
    client_finished: FinishedKey,
    client_traffic: TrafficSecret,
    server_traffic: TrafficSecret,
    exporter: ExporterSecret,
    main: MainSecret,
}

/// Taking 0-RTT data, until the client's EndOfEarlyData (§4.6).
pub(crate) struct WaitEndOfEarlyData {
    finish: Finish,
    client_handshake: TrafficSecret,
    /// The `record_size_limit` the server sent, which holds the client's
    /// records once they leave the 0-RTT key.
    read_limit: Option<usize>,
    /// The agreed `max_fragment_length`, which holds them too.
    read_fragment_limit: Option<usize>,
}

impl WaitEndOfEarlyData {
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        if !body.is_empty() {
            return Err(Error::DecodeError);
        }
        self.finish.transcript.add(encoded);
        cx.log(
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            self.client_handshake.as_bytes(),
        );
        cx.read_key = Some(self.client_handshake.traffic_keys()?);
        cx.read_limit = self.read_limit;
        cx.read_fragment_limit = self.read_fragment_limit;
        cx.session.early_open = false;
        Ok(server_phase(WaitClientFinished {
            finish: self.finish,
        }))
    }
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
            .verify_with_key(end_entity, &key, intermediates, &[], None, cx.now)?;
        self.finish.transcript.add(encoded);
        Ok(server_phase(WaitClientCertificateVerify {
            finish: self.finish,
            schemes: self.schemes,
            chain,
            key,
        }))
    }
}

/// Checks a client's CertificateVerify, in the handshake or after it
/// (§4.5.2): a scheme the server's CertificateRequest named, and a
/// signature by `key` over the transcript so far.
pub(crate) fn check_client_signature(
    body: &[u8],
    requested: &[SignatureScheme],
    key: &PublicKey,
    transcript: &Transcript,
) -> Result<SignatureScheme, Error> {
    let verify = CertificateVerify::decode(body)?;
    let scheme = SignatureScheme::from_code(verify.scheme)
        .filter(|scheme| scheme.is_supported() && requested.contains(scheme))
        .ok_or(Error::UnofferedSignatureScheme)?;
    let content = certificate_verify_content(Signer::Client, transcript.hash()?.as_bytes());
    scheme.verify(key, &content, verify.signature)?;
    Ok(scheme)
}

pub(crate) struct WaitClientCertificateVerify {
    finish: Finish,
    schemes: Vec<SignatureScheme>,
    chain: Vec<Certificate>,
    key: PublicKey,
}

impl WaitClientCertificateVerify {
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let scheme =
            check_client_signature(body, &self.schemes, &self.key, &self.finish.transcript)?;
        self.finish.transcript.add(encoded);
        cx.session.peer_scheme = Some(scheme);
        cx.session.peer_certificates = self.chain.into();
        Ok(server_phase(WaitClientFinished {
            finish: self.finish,
        }))
    }
}

pub(crate) struct WaitClientFinished {
    finish: Finish,
}

impl WaitClientFinished {
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let Finish {
            config,
            mut transcript,
            client_finished,
            client_traffic,
            server_traffic,
            exporter,
            main,
        } = self.finish;
        client_finished.verify(&transcript.hash()?, body)?;
        transcript.add(encoded);
        cx.log("CLIENT_TRAFFIC_SECRET_0", client_traffic.as_bytes());
        cx.read_key = Some(client_traffic.traffic_keys()?);
        let modes = cx.session.psk_modes;
        let wants_tickets =
            config.ticket_issuer().is_some() && (modes.dhe || (modes.ke && config.psk_ke()));
        let resumption = match wants_tickets {
            true => Some(main.resumption_secret(&transcript.hash()?)?),
            false => None,
        };
        drop(main);
        let post_handshake_auth = cx.session.post_handshake_auth
            && !matches!(config.post_handshake_auth(), ClientAuth::None);
        let mut traffic = Traffic {
            read: client_traffic,
            write: server_traffic,
            exporter,
            resumption,
            transcript: post_handshake_auth.then_some(transcript),
            next_ticket: 0,
        };
        // OpenSSL sends at most one ticket after a resumption
        // (SSL_CTX_set_num_tickets(3)).
        let count = match cx.session.resumed {
            true => config.num_tickets().min(1),
            false => config.num_tickets(),
        };
        send_tickets(
            &config,
            cx.session,
            &mut traffic,
            count,
            cx.rng,
            cx.now,
            cx.out,
        )?;
        Ok(Phase::Connected(Box::new(traffic)))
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
    EndOfEarlyData => WaitEndOfEarlyData,
    Certificate => WaitClientCertificate,
    CertificateVerify => WaitClientCertificateVerify,
    Finished => WaitClientFinished
);
