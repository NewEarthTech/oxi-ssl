//! The server's TLS 1.2 handshake (RFC 5246 §7.3, RFC 8422) as a state
//! machine whose states are types, entered when the server picks TLS 1.2
//! for a ClientHello.
//!
//! ```text
//! ClientHello → ServerHello, Certificate, ServerKeyExchange, [CertificateRequest,] ServerHelloDone
//!   WaitClientCertificate ─Certificate→ WaitClientKeyExchange
//!   WaitClientKeyExchange ─ClientKeyExchange→ WaitClientCertificateVerify (client certificate)
//!   WaitClientKeyExchange ─ClientKeyExchange→ WaitChangeCipherSpec
//!   WaitClientCertificateVerify ─CertificateVerify→ WaitChangeCipherSpec
//!   WaitChangeCipherSpec ─ChangeCipherSpec→ WaitFinished
//!   WaitFinished ─Finished→ connected, after ChangeCipherSpec, Finished
//! ```
//!
//! The server follows the client's preferences for the suite, the group,
//! and the signature scheme, as OpenSSL does unless told otherwise
//! (SSL_CTX_set_options(3), `SSL_OP_SERVER_PREFERENCE`), and takes only
//! what its configuration allows. It caches no session: its ServerHello
//! carries an empty session id and it sends no ticket.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_x509::Certificate;

use crate::codec::{CodeSet, U16List, Writer};
use crate::config::{CertifiedKey, ClientAuth};
use crate::connection::{Context, Phase};
use crate::extension::{
    self, ALPN, EC_POINT_FORMATS, ENCRYPT_THEN_MAC, EXTENDED_MASTER_SECRET, Extensions,
    RENEGOTIATION_INFO, SERVER_NAME, SIGNATURE_ALGORITHMS, SUPPORTED_GROUPS, read_empty,
    read_group_list, read_protocols, read_scheme_list, read_server_name, write_protocols,
};
use crate::group::KeyShare;
use crate::message::{CertificateVerify, ClientHello, encode, encode_finished, kind};
use crate::tls12::client::{is_tls12_group, keys_for, master_secret_of};
use crate::tls12::message::{
    ECDSA_SIGN, RSA_SIGN, decode_certificate, decode_client_key_exchange, encode_certificate,
    encode_certificate_request, encode_ecdh_params, encode_server_hello_done,
    encode_server_key_exchange, offers_uncompressed, read_renegotiation_info,
};
use crate::tls12::prf::{FinishedLabel, MasterSecret};
use crate::tls12::record::{Opener12, Sealer12};
use crate::tls12::suite::{Tls12Authentication, curve_group};
use crate::tls12::{DOWNGRADE_TLS12, EMPTY_RENEGOTIATION_INFO_SCSV, Traffic12};
use crate::{
    CertificateVerifier, Error, NamedGroup, ProtocolVersion, ServerConfig, SignatureScheme,
    Tls12CipherSuite, TranscriptHash,
};

/// The certificate the server signs with for one kind of suite, and the
/// scheme.
type Signing<'c> = (&'c CertifiedKey, SignatureScheme);

/// Answers a ClientHello the server takes in TLS 1.2 with ServerHello,
/// Certificate, ServerKeyExchange, a CertificateRequest when it asks for
/// a client certificate, and ServerHelloDone.
pub(crate) fn respond(
    config: Arc<ServerConfig>,
    hello: &ClientHello<'_>,
    encoded: &[u8],
    cx: &mut Context<'_>,
) -> Result<Phase, Error> {
    if !hello.compression_methods.contains(&0) {
        return Err(Error::InvalidLegacyField);
    }
    let empty = Extensions::default();
    let extensions = hello.extensions.as_ref().unwrap_or(&empty);
    let suites: CodeSet = hello.cipher_suites.iter().collect();

    // Secure renegotiation (RFC 5746 §3.6): the extension, empty, or the
    // signaling suite.
    let renegotiation = extensions
        .get(RENEGOTIATION_INFO)
        .map(read_renegotiation_info)
        .transpose()?;
    if renegotiation.is_some_and(|connection| !connection.is_empty()) {
        return Err(Error::InsecureRenegotiation);
    }
    let secure_renegotiation =
        renegotiation.is_some() || suites.contains(EMPTY_RENEGOTIATION_INFO_SCSV);

    let groups = extensions
        .get(SUPPORTED_GROUPS)
        .map(read_group_list)
        .transpose()?;
    let point_formats = extensions.get(EC_POINT_FORMATS);
    if let Some(data) = point_formats
        && !offers_uncompressed(data)?
        && groups.is_some()
    {
        return Err(Error::IllegalParameter);
    }
    // Without signature_algorithms a client takes only SHA-1 (RFC 5246
    // §7.4.1.4.1), which security level 2 refuses.
    let schemes = extensions
        .get(SIGNATURE_ALGORITHMS)
        .map(read_scheme_list)
        .transpose()?
        .unwrap_or_default();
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
    let alpn = choose_alpn(&config, extensions)?;
    let extended_master_secret = match extensions.get(EXTENDED_MASTER_SECRET) {
        Some(data) => read_empty(data).map(|()| config.extended_master_secret())?,
        None => false,
    };
    let etm_offered = match extensions.get(ENCRYPT_THEN_MAC) {
        Some(data) => read_empty(data).map(|()| config.encrypt_then_mac())?,
        None => false,
    };

    // The client's first group the server takes; with no list, the
    // server's first (RFC 8422 §4).
    let group = match groups {
        Some(list) => list
            .iter()
            .filter_map(NamedGroup::from_code)
            .find(|group| is_tls12_group(*group) && config.groups().contains(group)),
        None => config.groups().iter().copied().find(|g| is_tls12_group(*g)),
    }
    .ok_or(Error::NoCommonGroup)?;
    let client_groups: Option<CodeSet> = groups.map(|list| list.iter().collect());
    let chosen = config.certificates_for(server_name.as_deref())?;
    let signing = |kind: Tls12Authentication| {
        signing_for(
            &config,
            chosen.candidates,
            kind,
            client_groups.as_ref(),
            schemes,
        )
    };
    let usable = [
        signing(Tls12Authentication::Ecdsa),
        signing(Tls12Authentication::Rsa),
    ];
    let (suite, (certified, scheme)) = hello
        .cipher_suites
        .iter()
        .filter_map(Tls12CipherSuite::from_code)
        .filter(|suite| config.tls12_cipher_suites().contains(suite))
        .find_map(|suite| {
            let index = match suite.authentication() {
                Tls12Authentication::Ecdsa => 0,
                Tls12Authentication::Rsa => 1,
            };
            usable[index].map(|signing| (suite, signing))
        })
        .ok_or(Error::NoCommonCipherSuite)?;
    let encrypt_then_mac = etm_offered && suite.is_cbc();

    // A server that could have negotiated TLS 1.3 says so in the last
    // eight bytes of its random (RFC 9846 §4.2.3).
    let mut server_random = [0u8; 32];
    cx.rng
        .fill_bytes(&mut server_random)
        .map_err(|_| Error::Random)?;
    if config.offers(ProtocolVersion::Tls13) {
        server_random[24..].copy_from_slice(&DOWNGRADE_TLS12);
    }
    let mut answered: Vec<(u16, Vec<u8>)> = Vec::new();
    if chosen.by_name {
        answered.push((SERVER_NAME, Vec::new()));
    }
    if secure_renegotiation {
        answered.push((RENEGOTIATION_INFO, alloc::vec![0]));
    }
    if point_formats.is_some() {
        answered.push((EC_POINT_FORMATS, alloc::vec![1, 0]));
    }
    if encrypt_then_mac {
        answered.push((ENCRYPT_THEN_MAC, Vec::new()));
    }
    if extended_master_secret {
        answered.push((EXTENDED_MASTER_SECRET, Vec::new()));
    }
    if let Some(protocol) = alpn {
        let mut writer = Writer::new();
        write_protocols(&mut writer, [protocol]);
        answered.push((ALPN, writer.finish()?));
    }
    let server_hello = encode_server_hello(&server_random, suite, &answered)?;

    let mut core = Core {
        suite,
        client_random: hello.random,
        server_random,
        messages: encoded.to_vec(),
        extended_master_secret,
        encrypt_then_mac,
    };
    core.send(&server_hello, cx)?;
    let certificate = encode_certificate(certified.chain().iter().map(Certificate::to_der))?;
    core.send(&certificate, cx)?;
    let (share, public) = KeyShare::generate(group, cx.rng)?;
    let params = encode_ecdh_params(group.code(), &public)?;
    let mut signed = Vec::with_capacity(64 + params.len());
    signed.extend_from_slice(&core.client_random);
    signed.extend_from_slice(&core.server_random);
    signed.extend_from_slice(&params);
    let signature = scheme.sign_tls12(certified.key(), &signed, cx.rng)?;
    core.send(
        &encode_server_key_exchange(&params, scheme.code(), &signature)?,
        cx,
    )?;
    let verifier = match config.client_auth() {
        ClientAuth::None => None,
        ClientAuth::Optional(verifier) => Some((Arc::clone(verifier), false)),
        ClientAuth::Required(verifier) => Some((Arc::clone(verifier), true)),
    };
    let requested: Vec<SignatureScheme> = config
        .signature_schemes()
        .iter()
        .copied()
        .filter(|scheme| scheme.is_supported_tls12())
        .collect();
    if verifier.is_some() {
        let request = encode_certificate_request(
            &[RSA_SIGN, ECDSA_SIGN],
            requested.iter().map(|scheme| scheme.code()),
        )?;
        core.send(&request, cx)?;
    }
    core.send(&encode_server_hello_done()?, cx)?;

    let session = &mut *cx.session;
    session.client_random = hello.random;
    session.version = Some(ProtocolVersion::Tls12);
    session.tls12_suite = Some(suite);
    session.group = Some(group);
    session.origin_group = Some(group);
    session.local_scheme = Some(scheme);
    session.alpn = alpn.map(<[u8]>::to_vec);
    session.server_name = server_name;
    session.extended_master_secret = extended_master_secret;
    session.encrypt_then_mac = encrypt_then_mac;

    let exchange = WaitClientKeyExchange {
        core,
        share,
        client: None,
    };
    Ok(match verifier {
        Some((verifier, required)) => server_phase(WaitClientCertificate {
            exchange,
            verifier,
            required,
            requested,
        }),
        None => server_phase(exchange),
    })
}

/// The ALPN protocol for the client's offer, as in TLS 1.3 (RFC 7301
/// §3.2): the server's first that the client offers.
fn choose_alpn<'h>(
    config: &ServerConfig,
    extensions: &Extensions<'h>,
) -> Result<Option<&'h [u8]>, Error> {
    let Some(data) = extensions.get(ALPN) else {
        return Ok(None);
    };
    let offered = read_protocols(data)?;
    if config.alpn_protocols().is_empty() {
        return Ok(None);
    }
    config
        .alpn_protocols()
        .iter()
        .find_map(|protocol| offered.iter().copied().find(|name| *name == protocol))
        .map(Some)
        .ok_or(Error::NoApplicationProtocol)
}

/// The first certificate among `candidates` that authenticates suites of
/// `kind`, whose curve, for an ECDSA key, is one the client listed (RFC
/// 8422 §5.3), and whose key signs with a scheme the client offered and
/// the server allows, chosen in the client's order.
fn signing_for<'c>(
    config: &ServerConfig,
    candidates: &'c [CertifiedKey],
    kind: Tls12Authentication,
    client_groups: Option<&CodeSet>,
    offered: U16List<'_>,
) -> Option<Signing<'c>> {
    candidates.iter().find_map(|certified| {
        let key = certified.key();
        if Tls12Authentication::of_private(key) != Some(kind) {
            return None;
        }
        let curve_ok = match (curve_group(key), client_groups) {
            (Some(group), Some(groups)) => groups.contains(group.code()),
            _ => true,
        };
        if !curve_ok {
            return None;
        }
        certified
            .choose_scheme_tls12(config.signature_schemes(), offered.iter())
            .map(|scheme| (certified, scheme))
    })
}

/// A TLS 1.2 ServerHello: version 0x0303, an empty session id, the suite,
/// no compression, and `extensions`, with no extension block when there
/// are none (RFC 5246 §7.4.1.4).
fn encode_server_hello(
    random: &[u8; 32],
    suite: Tls12CipherSuite,
    extensions: &[(u16, Vec<u8>)],
) -> Result<Vec<u8>, Error> {
    encode(kind::SERVER_HELLO, |w| {
        w.u16(ProtocolVersion::Tls12.code());
        w.bytes(random);
        w.vec8(|_| {});
        w.u16(suite.code());
        w.u8(0);
        if !extensions.is_empty() {
            w.vec16(|w| {
                for (code, data) in extensions {
                    extension::write(w, *code, |w| w.bytes(data));
                }
            });
        }
    })
}

/// The server's TLS 1.2 states, each named for the client message it waits
/// for.
pub(crate) enum State {
    Certificate(Box<WaitClientCertificate>),
    ClientKeyExchange(Box<WaitClientKeyExchange>),
    CertificateVerify(Box<WaitClientCertificateVerify>),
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
            (Self::Certificate(state), kind::CERTIFICATE) => state.handle(body, encoded, cx),
            (Self::ClientKeyExchange(state), kind::CLIENT_KEY_EXCHANGE) => {
                state.handle(body, encoded, cx)
            }
            (Self::CertificateVerify(state), kind::CERTIFICATE_VERIFY) => {
                state.handle(body, encoded, cx)
            }
            (Self::Finished(state), kind::FINISHED) => state.handle(body, encoded, cx),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// The client's `change_cipher_spec`, which only
    /// [`WaitChangeCipherSpec`] takes.
    pub(crate) fn change_cipher_spec(self, cx: &mut Context<'_>) -> Result<Phase, Error> {
        match self {
            Self::ChangeCipherSpec(state) => {
                let WaitChangeCipherSpec {
                    core,
                    master,
                    sealer,
                    opener,
                } = *state;
                cx.read_key12 = Some(opener);
                Ok(server_phase(WaitFinished {
                    core,
                    master,
                    sealer,
                }))
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }
}

fn server_phase(state: impl Into<State>) -> Phase {
    Phase::Server12(state.into())
}

/// What every state after the server's flight carries.
pub(crate) struct Core {
    suite: Tls12CipherSuite,
    client_random: [u8; 32],
    server_random: [u8; 32],
    /// Every handshake message so far.
    messages: Vec<u8>,
    extended_master_secret: bool,
    encrypt_then_mac: bool,
}

impl Core {
    fn hash(&self) -> TranscriptHash {
        TranscriptHash::of(self.suite.prf_hash(), &self.messages)
    }

    /// Writes `message` in the clear and adds it to the transcript.
    fn send(&mut self, message: &[u8], cx: &mut Context<'_>) -> Result<(), Error> {
        cx.out.plaintext_handshake(message)?;
        self.messages.extend_from_slice(message);
        Ok(())
    }
}

/// The client's certificate, once it verified.
struct ClientIdentity {
    chain: Vec<Certificate>,
    key: PublicKey,
    requested: Vec<SignatureScheme>,
}

pub(crate) struct WaitClientCertificate {
    exchange: WaitClientKeyExchange,
    verifier: Arc<dyn CertificateVerifier>,
    required: bool,
    /// The schemes the CertificateRequest named.
    requested: Vec<SignatureScheme>,
}

impl WaitClientCertificate {
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let entries = decode_certificate(body)?;
        let mut chain = Vec::with_capacity(entries.len());
        for der in entries {
            chain.push(Certificate::from_der(der).map_err(|_| Error::BadCertificate)?);
        }
        let Some((end_entity, intermediates)) = chain.split_first() else {
            if self.required {
                return Err(Error::NoCertificate);
            }
            self.exchange.core.messages.extend_from_slice(encoded);
            return Ok(server_phase(self.exchange));
        };
        let key = end_entity
            .public_key()
            .map_err(|_| Error::UnsupportedCertificate)?;
        let typed = [Tls12Authentication::Ecdsa, Tls12Authentication::Rsa]
            .iter()
            .any(|kind| kind.takes(&key));
        if !typed {
            return Err(Error::UnsupportedCertificate);
        }
        self.verifier
            .verify(end_entity, intermediates, None, cx.now)?;
        self.exchange.core.messages.extend_from_slice(encoded);
        self.exchange.client = Some(ClientIdentity {
            chain,
            key,
            requested: self.requested,
        });
        Ok(server_phase(self.exchange))
    }
}

pub(crate) struct WaitClientKeyExchange {
    core: Core,
    share: KeyShare,
    client: Option<ClientIdentity>,
}

impl WaitClientKeyExchange {
    /// The client's ECDHE share completes the key exchange: the master
    /// secret, extended over the transcript so far when both sides offered
    /// it, and both directions' record keys.
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let Self {
            mut core,
            share,
            client,
        } = self;
        let public = decode_client_key_exchange(body)?;
        let pre_master_secret = share.complete(public)?;
        core.messages.extend_from_slice(encoded);
        let master = master_secret_of(
            core.suite,
            core.extended_master_secret,
            pre_master_secret.as_bytes(),
            &core.messages,
            &core.client_random,
            &core.server_random,
        )?;
        drop(pre_master_secret);
        cx.log("CLIENT_RANDOM", master.as_bytes());
        let (sealer, opener) = keys_for(
            core.suite,
            core.encrypt_then_mac,
            &master,
            &core.client_random,
            &core.server_random,
            false,
            cx,
        )?;
        let next = WaitChangeCipherSpec {
            core,
            master,
            sealer,
            opener,
        };
        Ok(match client {
            Some(client) => server_phase(WaitClientCertificateVerify { next, client }),
            None => server_phase(next),
        })
    }
}

pub(crate) struct WaitClientCertificateVerify {
    next: WaitChangeCipherSpec,
    client: ClientIdentity,
}

impl WaitClientCertificateVerify {
    /// The client's signature over the transcript so far, in a scheme the
    /// CertificateRequest named (RFC 5246 §7.4.8).
    fn handle(mut self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let verify = CertificateVerify::decode(body)?;
        let scheme = SignatureScheme::from_code(verify.scheme)
            .filter(|scheme| self.client.requested.contains(scheme))
            .ok_or(Error::UnofferedSignatureScheme)?;
        scheme.verify_tls12(&self.client.key, &self.next.core.messages, verify.signature)?;
        self.next.core.messages.extend_from_slice(encoded);
        cx.session.peer_scheme = Some(scheme);
        cx.session.peer_certificates = self.client.chain;
        Ok(server_phase(self.next))
    }
}

pub(crate) struct WaitChangeCipherSpec {
    core: Core,
    master: MasterSecret,
    sealer: Sealer12,
    opener: Opener12,
}

pub(crate) struct WaitFinished {
    core: Core,
    master: MasterSecret,
    sealer: Sealer12,
}

impl WaitFinished {
    /// The client's Finished, then the server's `change_cipher_spec` and
    /// Finished.
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let Self {
            mut core,
            master,
            sealer,
        } = self;
        master.check_finished(FinishedLabel::Client, core.hash().as_bytes(), body)?;
        core.messages.extend_from_slice(encoded);
        cx.out.change_cipher_spec12(sealer)?;
        let verify_data = master.verify_data(FinishedLabel::Server, core.hash().as_bytes())?;
        cx.out.handshake(&encode_finished(&verify_data)?);
        Ok(Phase::Connected12(Box::new(Traffic12 {
            master,
            client_random: core.client_random,
            server_random: core.server_random,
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
    Certificate => WaitClientCertificate,
    ClientKeyExchange => WaitClientKeyExchange,
    CertificateVerify => WaitClientCertificateVerify,
    ChangeCipherSpec => WaitChangeCipherSpec,
    Finished => WaitFinished
);
