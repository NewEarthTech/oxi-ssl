//! The server's TLS 1.2 handshake (RFC 5246 §7.3) as a state machine whose
//! states are types, entered when the server picks TLS 1.2 for a
//! ClientHello.
//!
//! ```text
//! ClientHello (full) → ServerHello, [Certificate,] [ServerKeyExchange,] [CertificateRequest,] ServerHelloDone
//!   WaitClientCertificate ─Certificate→ WaitClientKeyExchange
//!   WaitClientKeyExchange ─ClientKeyExchange→ WaitClientCertificateVerify (client certificate)
//!   WaitClientKeyExchange ─ClientKeyExchange→ WaitChangeCipherSpec
//!   WaitClientCertificateVerify ─CertificateVerify→ WaitChangeCipherSpec
//!   WaitChangeCipherSpec ─ChangeCipherSpec→ WaitFinished
//!   WaitFinished ─Finished→ connected, after [NewSessionTicket,] ChangeCipherSpec, Finished
//! ClientHello (resumed) → ServerHello, ChangeCipherSpec, Finished
//!   WaitChangeCipherSpec ─ChangeCipherSpec→ WaitFinished ─Finished→ connected
//! ```
//!
//! By default the server picks the suite in its own order of preference,
//! which puts ChaCha20-Poly1305 first, where OpenSSL's follows the client's
//! order unless told otherwise (SSL_CTX_set_options(3),
//! `SSL_OP_CIPHER_SERVER_PREFERENCE`), and follows the client's preferences
//! for the group and the signature scheme, as OpenSSL does;
//! [`ServerConfigBuilder::server_preference`](crate::ServerConfigBuilder::server_preference)
//! sets whose order picks all three. It takes only what its configuration
//! allows, and with `strict` only a certificate chain the client's lists
//! cover. It resumes a session from a ticket it
//! sealed (RFC 5077) or from its session cache (RFC 5246 §7.4.1.2), and
//! only a session with the extended master secret (RFC 7627 §5.3); after a
//! full handshake with the extended master secret it issues a ticket to a
//! client that asks for one, and otherwise keeps the session under a new
//! session ID.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_pkcs::{PrivateKey, PublicKey};
use oxi_ssl_pkey::dh;
use oxi_ssl_pkey::rsa::RsaPrivateKey;
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::Certificate;
use zeroize::{Zeroize, Zeroizing};

use crate::alert::{Alert, AlertDescription};
use crate::chain_check::{ExtendedCertificate, KeyCurve, certificate_schemes, key_curve};
use crate::codec::{CodeSet, U16List, Writer};
use crate::config::{CertifiedKey, ClientAuth, ExternalPsk};
use crate::connection::{Context, Phase};
use crate::extension::{
    self, ALPN, EC_POINT_FORMATS, ENCRYPT_THEN_MAC, EXTENDED_MASTER_SECRET, Extensions,
    MAX_FRAGMENT_LENGTH, RENEGOTIATION_INFO, SERVER_NAME, SESSION_TICKET, SIGNATURE_ALGORITHMS,
    STATUS_REQUEST, SUPPORTED_GROUPS, read_empty, read_group_list, read_max_fragment_length,
    read_protocols, read_scheme_list, read_server_name, read_status_request, write_protocols,
};
use crate::group::KeyShare;
use crate::message::{CertificateVerify, ClientHello, encode, encode_finished, kind};
use crate::resumption::{Cached, SESSION_ID_LEN, Session12, new_session_id};
use crate::tls12::client::{is_tls12_group, keys_for, master_secret_of};
use crate::tls12::dhe;
use crate::tls12::key_exchange::{Premaster, decrypt_premaster, psk_premaster};
use crate::tls12::message::{
    ClientKeyExchange, DhParams, ECDSA_SIGN, NewSessionTicket12, PskServerKeyExchange, RSA_SIGN,
    decode_certificate, encode_certificate, encode_certificate_request, encode_certificate_status,
    encode_ecdh_params, encode_server_hello_done, encode_server_key_exchange, offers_uncompressed,
    read_renegotiation_info,
};
use crate::tls12::prf::{FinishedLabel, MasterSecret};
use crate::tls12::record::{Opener12, Sealer12};
use crate::tls12::suite::{
    RecordCipher, Tls12Authentication, Tls12KeyExchange, curve_group, usage_signs,
};
use crate::tls12::{DOWNGRADE_TLS12, EMPTY_RENEGOTIATION_INFO_SCSV, Traffic12};
use crate::{
    CertificateVerifier, Error, NamedGroup, ProtocolVersion, ServerConfig, SignatureScheme,
    Tls12CipherSuite, TranscriptHash,
};

/// The certificate the server signs with for one kind of suite, and the
/// scheme.
type Signing<'c> = (&'c CertifiedKey, SignatureScheme);

/// What a ClientHello offers that the server's TLS 1.2 answer is made
/// from.
struct ClientOffer<'h> {
    /// The client's suites, to find a session's suite among them.
    suites: CodeSet,
    /// The client's suites in its order.
    suite_order: U16List<'h>,
    /// Whether the client sent an empty `renegotiation_info` or the
    /// signaling suite (RFC 5746 §3.6).
    secure_renegotiation: bool,
    groups: Option<U16List<'h>>,
    point_formats: bool,
    schemes: U16List<'h>,
    server_name: Option<String>,
    /// Whether the client offered the extended master secret, and whether
    /// the server answers it.
    offered_ems: bool,
    extended_master_secret: bool,
    /// Whether the client offered encrypt-then-MAC and the server answers
    /// it.
    encrypt_then_mac: bool,
    /// The client's `session_ticket` extension, when the server takes
    /// tickets: empty to ask for one, or the ticket.
    ticket: Option<&'h [u8]>,
    /// Whether the client asks for an OCSP response (RFC 6066 §8).
    status_request: bool,
    /// The client's `max_fragment_length` code and length. A server of TLS
    /// 1.2 answers no `record_size_limit`, so it takes this one beside it
    /// (RFC 8449 §5 sets it aside only where the other is answered).
    max_fragment_length: Option<(u8, usize)>,
}

impl<'h> ClientOffer<'h> {
    fn read(config: &ServerConfig, hello: &ClientHello<'h>) -> Result<Self, Error> {
        if !hello.compression_methods.contains(&0) {
            return Err(Error::InvalidLegacyField);
        }
        let empty = Extensions::default();
        let extensions = hello.extensions.as_ref().unwrap_or(&empty);
        let suites: CodeSet = hello.cipher_suites.iter().collect();

        // Secure renegotiation (RFC 5746 §3.6): the extension, empty, or
        // the signaling suite.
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
        let offered_ems = match extensions.get(EXTENDED_MASTER_SECRET) {
            Some(data) => read_empty(data).map(|()| true)?,
            None => false,
        };
        let encrypt_then_mac = match extensions.get(ENCRYPT_THEN_MAC) {
            Some(data) => read_empty(data).map(|()| config.encrypt_then_mac())?,
            None => false,
        };
        let ticket = extensions
            .get(SESSION_TICKET)
            .filter(|_| config.tls12_tickets());
        let status_request = extensions
            .get(STATUS_REQUEST)
            .map(read_status_request)
            .transpose()?
            .unwrap_or(false);
        let max_fragment_length = extensions
            .get(MAX_FRAGMENT_LENGTH)
            .map(read_max_fragment_length)
            .transpose()?;
        Ok(Self {
            suites,
            suite_order: hello.cipher_suites,
            secure_renegotiation,
            groups,
            point_formats: point_formats.is_some(),
            schemes,
            server_name,
            offered_ems,
            extended_master_secret: offered_ems && config.extended_master_secret(),
            encrypt_then_mac,
            ticket,
            status_request,
            max_fragment_length,
        })
    }

    /// Answers an agreed `max_fragment_length`, which holds every record
    /// both ways from the ServerHello on (RFC 6066 §4).
    fn answer_fragment_length(&self, answered: &mut Vec<(u16, Vec<u8>)>, cx: &mut Context<'_>) {
        if let Some((code, len)) = self.max_fragment_length {
            answered.push((MAX_FRAGMENT_LENGTH, alloc::vec![code]));
            cx.out.set_fragment_limit(len);
            cx.read_fragment_limit = Some(len);
        }
    }
}

/// Answers a ClientHello the server takes in TLS 1.2: an abbreviated
/// handshake for a session it can resume, and a full one otherwise.
pub(crate) fn respond(
    config: Arc<ServerConfig>,
    hello: &ClientHello<'_>,
    encoded: &[u8],
    cx: &mut Context<'_>,
) -> Result<Phase, Error> {
    let offer = ClientOffer::read(&config, hello)?;
    // A name the server does not know, before anything else it answers.
    config.check_name(offer.server_name.as_deref())?;
    if config.warns_of_name(offer.server_name.as_deref()) {
        cx.out
            .alert(Alert::warning(AlertDescription::UnrecognizedName))?;
    }
    let empty = Extensions::default();
    let alpn = choose_alpn(&config, hello.extensions.as_ref().unwrap_or(&empty))?;
    match find_session(&config, hello, &offer, cx)? {
        Some(session) => resume(config, hello, encoded, &offer, alpn, session, cx),
        None => full_handshake(config, hello, encoded, &offer, alpn, cx),
    }
}

/// The session the ClientHello offers, from its ticket or else from the
/// session cache by its session ID, if the server can resume it: still
/// valid, its suite one the client offers and the server allows, the same
/// server name (RFC 6066 §3), and the client's certificate in it when the
/// server requires one.
///
/// # Errors
///
/// [`Error::ExtendedMasterSecretRequired`] for a ClientHello that offers
/// such a session without the extended master secret, which every session
/// here has (RFC 7627 §5.3), as OpenSSL refuses it.
fn find_session(
    config: &ServerConfig,
    hello: &ClientHello<'_>,
    offer: &ClientOffer<'_>,
    cx: &Context<'_>,
) -> Result<Option<Session12>, Error> {
    let from_ticket = offer
        .ticket
        .filter(|ticket| !ticket.is_empty())
        .and_then(|ticket| Session12::open(config.ticket_openers()?, ticket));
    let found = match from_ticket {
        Some(session) => Some(session),
        None if !hello.session_id.is_empty() => config
            .session_cache()
            .and_then(|cache| cache.get(hello.session_id, cx.now))
            .and_then(|cached| match cached {
                Cached::Tls12(session) => Some(session),
                Cached::Tls13(_) => None,
            }),
        None => None,
    };
    let Some(session) = found else {
        return Ok(None);
    };
    let same_name = match (&session.server_name, &offer.server_name) {
        (Some(kept), Some(sent)) => kept.eq_ignore_ascii_case(sent),
        (kept, sent) => kept.is_none() && sent.is_none(),
    };
    let requires_client = matches!(config.client_auth(), ClientAuth::Required(_));
    let usable = session.is_valid_at(cx.now)
        && offer.suites.contains(session.suite.code())
        && config.tls12_cipher_suites().contains(&session.suite)
        && same_name
        && (!requires_client || !session.peer_chain.is_empty());
    if !usable {
        return Ok(None);
    }
    if !offer.offered_ems {
        return Err(Error::ExtendedMasterSecretRequired);
    }
    Ok(offer.extended_master_secret.then_some(session))
}

/// A fresh `ServerHello.random`, which ends with the downgrade sentinel
/// when the server could have negotiated TLS 1.3 (RFC 9846 §4.2.3).
fn server_random(config: &ServerConfig, cx: &mut Context<'_>) -> Result<[u8; 32], Error> {
    let mut random = [0u8; 32];
    cx.rng.fill_bytes(&mut random).map_err(|_| Error::Random)?;
    if config.offers(ProtocolVersion::Tls13) {
        random[24..].copy_from_slice(&DOWNGRADE_TLS12);
    }
    Ok(random)
}

/// The abbreviated handshake (RFC 5246 §7.3): ServerHello echoing the
/// client's session ID, then `change_cipher_spec` and Finished under keys
/// from the session's master secret and the new randoms.
fn resume(
    config: Arc<ServerConfig>,
    hello: &ClientHello<'_>,
    encoded: &[u8],
    offer: &ClientOffer<'_>,
    alpn: Option<&[u8]>,
    session: Session12,
    cx: &mut Context<'_>,
) -> Result<Phase, Error> {
    let suite = session.suite;
    let encrypt_then_mac = offer.encrypt_then_mac && suite.is_cbc();
    let server_random = server_random(&config, cx)?;
    // No server_name (RFC 6066 §3), no point formats, and no ticket: the
    // session is kept as it is.
    let mut answered: Vec<(u16, Vec<u8>)> = Vec::new();
    if offer.secure_renegotiation {
        answered.push((RENEGOTIATION_INFO, alloc::vec![0]));
    }
    if encrypt_then_mac {
        answered.push((ENCRYPT_THEN_MAC, Vec::new()));
    }
    answered.push((EXTENDED_MASTER_SECRET, Vec::new()));
    if let Some(protocol) = alpn {
        answered.push((ALPN, alpn_extension(protocol)?));
    }
    offer.answer_fragment_length(&mut answered, cx);
    let server_hello = encode_server_hello(&server_random, hello.session_id, suite, &answered)?;
    let mut core = Core {
        config,
        suite,
        client_random: hello.random,
        server_random,
        messages: encoded.to_vec(),
        extended_master_secret: true,
        encrypt_then_mac,
        client_version: hello.legacy_version,
        server_name: offer.server_name.clone(),
        issue: Issue::None,
    };
    core.send(&server_hello, cx)?;
    let Session12 {
        master,
        server_name,
        psk_identity,
        peer_chain,
        ..
    } = session;
    cx.session.client_random = hello.random;
    cx.log("CLIENT_RANDOM", master.as_bytes());
    let (sealer, opener) = core.keys(&master, cx)?;
    cx.out.change_cipher_spec12(sealer)?;
    let verify_data = master.verify_data(FinishedLabel::Server, core.hash().as_bytes())?;
    let finished = encode_finished(&verify_data)?;
    cx.out.handshake(&finished);
    core.messages.extend_from_slice(&finished);

    let record = &mut *cx.session;
    record.version = Some(ProtocolVersion::Tls12);
    record.tls12_suite = Some(suite);
    record.resumed = true;
    record.alpn = alpn.map(<[u8]>::to_vec);
    record.server_name = server_name;
    record.psk_identity = psk_identity;
    record.peer_certificates = peer_chain;
    record.extended_master_secret = true;
    record.encrypt_then_mac = encrypt_then_mac;
    Ok(server_phase(WaitChangeCipherSpec {
        core,
        master,
        opener,
        reply: None,
    }))
}

/// How the server meets a suite's key exchange, as it chose it.
enum Plan<'c> {
    /// Sign the ECDHE share in `group` with this certificate and scheme.
    Ecdhe(Signing<'c>, NamedGroup),
    /// Decrypt with the RSA key of the candidate certificate at this
    /// index.
    Rsa(usize),
    Psk,
    EcdhePsk(NamedGroup),
    RsaPsk(usize),
    /// Sign the DH parameters of `group` and a new public value with this
    /// certificate and scheme.
    Dhe(Signing<'c>, dh::Group),
    DhePsk(dh::Group),
}

/// The full handshake: ServerHello, the server's certificate unless the
/// suite is PSK, ECDHE_PSK, or DHE_PSK, its ServerKeyExchange as the key
/// exchange needs one, a CertificateRequest when it asks for a client
/// certificate, and ServerHelloDone.
fn full_handshake(
    config: Arc<ServerConfig>,
    hello: &ClientHello<'_>,
    encoded: &[u8],
    offer: &ClientOffer<'_>,
    alpn: Option<&[u8]>,
    cx: &mut Context<'_>,
) -> Result<Phase, Error> {
    // The first group both take in the order the server follows, the
    // client's by default; with no list, the server's first (RFC 8422 §4).
    let by_server = config.others_by_server();
    let both = |list: U16List<'_>| {
        crate::config::in_order(
            config.groups(),
            |group| group.code(),
            list.iter(),
            by_server,
        )
    };
    let group = match offer.groups {
        Some(list) => both(list).into_iter().find(|group| is_tls12_group(*group)),
        None => config.groups().iter().copied().find(|g| is_tls12_group(*g)),
    };
    // The group of a DHE suite (RFC 7919 §4): for a client that lists
    // FFDHE groups, the first FFDHE group both take, and none, so no DHE
    // suite, when the server takes none of them; for one that lists none,
    // the server's first.
    let server_ffdhe = || config.groups().iter().filter_map(|group| group.ffdhe());
    let dhe_group = match offer.groups {
        Some(list) if list.iter().any(dhe::is_ffdhe_code) => {
            both(list).into_iter().find_map(NamedGroup::ffdhe)
        }
        _ => server_ffdhe().next(),
    };
    let client_groups: Option<CodeSet> = offer.groups.map(|list| list.iter().collect());
    let chosen = config.certificates_for(offer.server_name.as_deref())?;
    // The certificates to choose among, each with its place in its set:
    // the extended ones the client's offer finds valid, or the default
    // set. With no extended one valid, no suite that needs a certificate
    // runs.
    let pool: Vec<(usize, &CertifiedKey)> = match config.extended() {
        Some(extended) => {
            let shared = crate::chain_check::shared_schemes(
                offer.schemes.iter(),
                config.signature_schemes(),
                false,
            );
            let offered: CodeSet = offer.schemes.iter().collect();
            let check_offer = crate::chain_check::Offer {
                tls13: false,
                schemes: &shared,
                cert_schemes: &offered,
                groups: client_groups.as_ref(),
                authorities: None,
                certificate_types: None,
                strict: config.strict(),
            };
            extended
                .select(&check_offer)?
                .into_iter()
                .map(|index| (index, extended.certificates[index].certified()))
                .collect()
        }
        None => chosen.candidates.iter().enumerate().collect(),
    };
    let keys: Vec<&CertifiedKey> = pool.iter().map(|&(_, certified)| certified).collect();
    let signing = |kind: Tls12Authentication| {
        signing_for(&config, &keys, kind, client_groups.as_ref(), offer.schemes)
    };
    // An ECDSA, EdDSA, or RSASSA-PSS certificate serves a suite only with a
    // scheme the client offered for its key, as both oracles pass one over.
    // An rsaEncryption certificate serves every suite of its kind whatever
    // schemes the client offered (under `strict`, those that cover its
    // chain), and the suite chosen then fails without a scheme for its key,
    // as both oracles fail it ("no suitable signature algorithm"), RSA key
    // exchange and RSA_PSK included, where the key decrypts (RFC 5246
    // §7.4.2).
    let offered: CodeSet = offer.schemes.iter().collect();
    let rsa_encryption = pool.iter().find(|(_, certified)| {
        matches!(certified.key(), PrivateKey::Rsa(_))
            && (!config.strict() || strictly_covered(certified, &offered, client_groups.as_ref()))
    });
    let usable = [
        signing(Tls12Authentication::Ecdsa).map(Ok),
        signing(Tls12Authentication::Rsa)
            .map(Ok)
            .or_else(|| rsa_encryption.map(|_| Err(Error::NoCommonSignatureScheme))),
    ];
    let decrypting = rsa_encryption.map(|&(index, certified)| {
        certified
            .choose_scheme_tls12(config.signature_schemes(), offer.schemes.iter())
            .map(|_| index)
            .ok_or(Error::NoCommonSignatureScheme)
    });
    let has_psk = config.has_psk();
    // Whether a suite the server could otherwise run wanted a group, so a
    // ClientHello with no group in common is told so.
    let mut wanted_group = false;
    // The server's order by default, which puts ChaCha20-Poly1305 first
    // (ServerConfigBuilder::tls12_cipher_suites), or the client's.
    let mut ordered = crate::config::in_order(
        config.tls12_cipher_suites(),
        |suite| suite.code(),
        offer.suite_order.iter(),
        config.suite_by_server(),
    );
    if config.prioritize_chacha()
        && offer
            .suite_order
            .iter()
            .next()
            .and_then(Tls12CipherSuite::from_code)
            .is_some_and(|suite| suite.record_cipher() == RecordCipher::ChaCha20Poly1305)
    {
        ordered.sort_by_key(|suite| suite.record_cipher() != RecordCipher::ChaCha20Poly1305);
    }
    let (suite, plan) = ordered
        .into_iter()
        .find_map(|suite| {
            let kx = suite.key_exchange();
            let signing = match suite.authentication() {
                Tls12Authentication::Ecdsa => usable[0],
                _ => usable[1],
            };
            let ready = match kx {
                Tls12KeyExchange::Ecdhe | Tls12KeyExchange::Dhe => signing.is_some(),
                _ => !kx.uses_psk() || has_psk,
            };
            if ready
                && ((kx.uses_ecdhe() && group.is_none()) || (kx.uses_dhe() && dhe_group.is_none()))
            {
                wanted_group = true;
            }
            let plan = match kx {
                Tls12KeyExchange::Ecdhe => {
                    let group = group?;
                    signing?.map(|signing| Plan::Ecdhe(signing, group))
                }
                Tls12KeyExchange::Rsa => decrypting?.map(Plan::Rsa),
                Tls12KeyExchange::Psk => Ok(has_psk.then_some(Plan::Psk)?),
                Tls12KeyExchange::EcdhePsk => Ok(Plan::EcdhePsk(group.filter(|_| has_psk)?)),
                Tls12KeyExchange::RsaPsk => decrypting.filter(|_| has_psk)?.map(Plan::RsaPsk),
                Tls12KeyExchange::Dhe => {
                    let group = dhe_group?;
                    signing?.map(|signing| Plan::Dhe(signing, group))
                }
                Tls12KeyExchange::DhePsk => Ok(Plan::DhePsk(dhe_group.filter(|_| has_psk)?)),
            };
            Some(plan.map(|plan| (suite, plan)))
        })
        .ok_or(if wanted_group {
            Error::NoCommonGroup
        } else {
            Error::NoCommonCipherSuite
        })??;
    let kx = suite.key_exchange();
    let encrypt_then_mac = offer.encrypt_then_mac && suite.is_cbc();
    let extended_master_secret = offer.extended_master_secret;
    // A session goes on only with the extended master secret (RFC 7627
    // §5.3): in a ticket for a client that asks for one, and under a new
    // session ID otherwise.
    // `-no_resume_ephemeral` keeps no session of an ephemeral key
    // exchange.
    let resumable = config.resume_ephemeral() || !(kx.uses_ecdhe() || kx.uses_dhe());
    let issue = if !extended_master_secret || !resumable {
        Issue::None
    } else if offer.ticket.is_some() && config.ticket_keys().is_some() {
        Issue::Ticket
    } else if let Some(cache) = config.session_cache() {
        Issue::Cache(new_session_id(config.session_id_prefix(), cache, cx.rng)?)
    } else {
        Issue::None
    };

    let certified = match plan {
        Plan::Ecdhe((certified, _), _) | Plan::Dhe((certified, _), _) => Some(certified),
        Plan::Rsa(index) | Plan::RsaPsk(index) => pool
            .iter()
            .find(|&&(at, _)| at == index)
            .map(|&(_, certified)| certified),
        Plan::Psk | Plan::EcdhePsk(_) | Plan::DhePsk(_) => None,
    };
    // The end-entity certificate's OCSP response, which the ServerHello
    // announces only when there is one, as OpenSSL's server does.
    let stapled = match certified {
        Some(certified) if offer.status_request => config
            .ocsp_responses(certified.chain(), ProtocolVersion::Tls12)
            .into_iter()
            .next()
            .flatten(),
        _ => None,
    };

    let server_random = server_random(&config, cx)?;
    let ecc = kx.uses_ecdhe() || suite.authentication() == Tls12Authentication::Ecdsa;
    let mut answered: Vec<(u16, Vec<u8>)> = Vec::new();
    if chosen.by_name {
        answered.push((SERVER_NAME, Vec::new()));
    }
    if offer.secure_renegotiation {
        answered.push((RENEGOTIATION_INFO, alloc::vec![0]));
    }
    if offer.point_formats && ecc {
        answered.push((EC_POINT_FORMATS, alloc::vec![1, 0]));
    }
    if issue == Issue::Ticket {
        answered.push((SESSION_TICKET, Vec::new()));
    }
    if stapled.is_some() {
        answered.push((STATUS_REQUEST, Vec::new()));
    }
    if encrypt_then_mac {
        answered.push((ENCRYPT_THEN_MAC, Vec::new()));
    }
    if extended_master_secret {
        answered.push((EXTENDED_MASTER_SECRET, Vec::new()));
    }
    if let Some(protocol) = alpn {
        answered.push((ALPN, alpn_extension(protocol)?));
    }
    offer.answer_fragment_length(&mut answered, cx);
    let session_id = match &issue {
        Issue::Cache(id) => &id[..],
        _ => &[],
    };
    let server_hello = encode_server_hello(&server_random, session_id, suite, &answered)?;

    let mut core = Core {
        config: Arc::clone(&config),
        suite,
        client_random: hello.random,
        server_random,
        messages: encoded.to_vec(),
        extended_master_secret,
        encrypt_then_mac,
        client_version: hello.legacy_version,
        server_name: offer.server_name.clone(),
        issue,
    };
    core.send(&server_hello, cx)?;
    if let Some(certified) = certified {
        let certificate = encode_certificate(certified.chain().iter().map(Certificate::to_der))?;
        core.send(&certificate, cx)?;
    }
    if let Some(response) = &stapled {
        core.send(&encode_certificate_status(response)?, cx)?;
    }
    let hint = config.psk_identity_hint();
    let (exchange, scheme, group) = match plan {
        Plan::Ecdhe((certified, scheme), group) => {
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
            (ServerKx::Ecdhe(share), Some(scheme), Some(group))
        }
        Plan::EcdhePsk(group) => {
            let (share, public) = KeyShare::generate(group, cx.rng)?;
            let message = PskServerKeyExchange {
                hint: hint.unwrap_or_default(),
                ecdhe: Some((group.code(), &public)),
                dhe: None,
            };
            core.send(&message.encode()?, cx)?;
            (ServerKx::EcdhePsk(share), None, Some(group))
        }
        // A key pair made for this handshake alone (RFC 7919 §5.2's short
        // exponent, as OpenSSL draws it), which the ClientKeyExchange
        // consumes.
        Plan::Dhe((certified, scheme), group) => {
            let (ephemeral, public) = dhe::Ephemeral::generate(group, cx.rng)?;
            let params = DhParams {
                p: group.p(),
                g: group.g(),
                ys: &public,
            }
            .encode()?;
            let mut signed = Vec::with_capacity(64 + params.len());
            signed.extend_from_slice(&core.client_random);
            signed.extend_from_slice(&core.server_random);
            signed.extend_from_slice(&params);
            let signature = scheme.sign_tls12(certified.key(), &signed, cx.rng)?;
            core.send(
                &encode_server_key_exchange(&params, scheme.code(), &signature)?,
                cx,
            )?;
            (ServerKx::Dhe(ephemeral), Some(scheme), dhe::named(group))
        }
        Plan::DhePsk(group) => {
            let (ephemeral, public) = dhe::Ephemeral::generate(group, cx.rng)?;
            let message = PskServerKeyExchange {
                hint: hint.unwrap_or_default(),
                ecdhe: None,
                dhe: Some(DhParams {
                    p: group.p(),
                    g: group.g(),
                    ys: &public,
                }),
            };
            core.send(&message.encode()?, cx)?;
            (ServerKx::DhePsk(ephemeral), None, dhe::named(group))
        }
        Plan::Rsa(index) => (ServerKx::Rsa(index), None, None),
        Plan::Psk | Plan::RsaPsk(_) => {
            if let Some(hint) = hint {
                let message = PskServerKeyExchange {
                    hint,
                    ecdhe: None,
                    dhe: None,
                };
                core.send(&message.encode()?, cx)?;
            }
            match plan {
                Plan::RsaPsk(index) => (ServerKx::RsaPsk(index), None, None),
                _ => (ServerKx::Psk, None, None),
            }
        }
    };
    // A pre-shared key authenticates the client in the PSK suites (RFC
    // 4279 §2), which take no client certificate.
    let verifier = match config.client_auth() {
        _ if !kx.allows_client_certificate() => None,
        ClientAuth::None => None,
        ClientAuth::Optional(verifier) => Some((Arc::clone(verifier), false)),
        ClientAuth::Required(verifier) => Some((Arc::clone(verifier), true)),
    };
    let requested: Vec<SignatureScheme> = config
        .requested_schemes()
        .iter()
        .copied()
        .filter(|scheme| scheme.is_supported_tls12())
        .collect();
    if verifier.is_some() {
        let request = encode_certificate_request(
            &certificate_types(&requested),
            requested.iter().map(|scheme| scheme.code()),
            config.certificate_authorities(),
        )?;
        core.send(&request, cx)?;
    }
    core.send(&encode_server_hello_done()?, cx)?;

    let session = &mut *cx.session;
    session.client_random = hello.random;
    session.version = Some(ProtocolVersion::Tls12);
    session.tls12_suite = Some(suite);
    session.group = group;
    session.origin_group = group;
    session.local_scheme = scheme;
    session.alpn = alpn.map(<[u8]>::to_vec);
    session.server_name.clone_from(&offer.server_name);
    session.extended_master_secret = extended_master_secret;
    session.encrypt_then_mac = encrypt_then_mac;

    let exchange = WaitClientKeyExchange {
        core,
        exchange,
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

/// The ALPN extension's data, naming `protocol`.
fn alpn_extension(protocol: &[u8]) -> Result<Vec<u8>, Error> {
    let mut writer = Writer::new();
    write_protocols(&mut writer, [protocol]);
    writer.finish()
}

/// The first certificate among `candidates` that authenticates suites of
/// `kind`, whose curve, for an ECDSA key, is one the client listed (RFC
/// 8422 §5.3), and whose key signs with a scheme the client offered and
/// the server allows, chosen in the client's order.
fn signing_for<'c>(
    config: &ServerConfig,
    candidates: &[&'c CertifiedKey],
    kind: Tls12Authentication,
    client_groups: Option<&CodeSet>,
    offered: U16List<'_>,
) -> Option<Signing<'c>> {
    let offered_set: CodeSet = offered.iter().collect();
    let allowed = config.signature_schemes();
    let ranked = crate::config::by_client_order(
        candidates,
        |certified| {
            certified
                .tls12_schemes()
                .iter()
                .filter(|scheme| allowed.contains(scheme))
                .map(|scheme| scheme.code())
                .collect()
        },
        offered,
    );
    ranked.into_iter().find_map(|certified| {
        let key = certified.key();
        if Tls12Authentication::of_private(key) != Some(kind) {
            return None;
        }
        // An ECDSA key whose certificate does not let it sign is passed
        // over, as both oracles pass it over; an EdDSA one is not, as both
        // serve it (and their clients refuse it).
        if matches!(key, PrivateKey::Ec { .. })
            && !certified.chain().first().is_some_and(usage_signs)
        {
            return None;
        }
        let curve_ok = match (curve_group(key), client_groups) {
            (Some(group), Some(groups)) => groups.contains(group.code()),
            _ => true,
        };
        if !curve_ok
            || (config.strict() && !strictly_covered(certified, &offered_set, client_groups))
        {
            return None;
        }
        if config.others_by_server() {
            certified.choose_scheme_tls12_by_server(config.signature_schemes(), &offered_set)
        } else {
            certified.choose_scheme_tls12(config.signature_schemes(), offered.iter())
        }
        .map(|scheme| (certified, scheme))
    })
}

/// The certificate types a TLS 1.2 CertificateRequest asks for, by the
/// schemes it names (RFC 5246 §7.4.4, RFC 8422 §5.5), as OpenSSL derives
/// them: `rsa_sign` for an RSA scheme and `ecdsa_sign` for an ECDSA or
/// EdDSA one.
fn certificate_types(requested: &[SignatureScheme]) -> Vec<u8> {
    let has = |kind: Tls12Authentication| {
        requested.iter().any(|scheme| {
            let fits = match scheme.key() {
                crate::signature::SchemeKey::Ecdsa(_)
                | crate::signature::SchemeKey::Ed25519
                | crate::signature::SchemeKey::Ed448 => Tls12Authentication::Ecdsa,
                crate::signature::SchemeKey::RsaPssRsae
                | crate::signature::SchemeKey::RsaPssPss
                | crate::signature::SchemeKey::RsaPkcs1 => Tls12Authentication::Rsa,
                _ => return false,
            };
            fits == kind
        })
    };
    let mut types = Vec::new();
    if has(Tls12Authentication::Rsa) {
        types.push(RSA_SIGN);
    }
    if has(Tls12Authentication::Ecdsa) {
        types.push(ECDSA_SIGN);
    }
    types
}

/// Whether the client's lists cover `certified`'s chain, as `s_server
/// -strict` holds a TLS 1.2 chain to them: each certificate but a
/// self-issued one signed with a scheme the client offered, and each
/// authority's EC key on a curve it listed, which a curve no TLS group
/// names never is.
fn strictly_covered(
    certified: &CertifiedKey,
    offered: &CodeSet,
    client_groups: Option<&CodeSet>,
) -> bool {
    certified
        .chain()
        .iter()
        .enumerate()
        .all(|(index, certificate)| {
            let signed = certificate.subject() == certificate.issuer()
                || certificate_schemes(certificate)
                    .iter()
                    .any(|scheme| offered.contains(scheme.code()));
            let curve_listed = index == 0
                || match (key_curve(certificate), client_groups) {
                    (KeyCurve::NotEc, _) | (_, None) => true,
                    (KeyCurve::Group(code), Some(groups)) => groups.contains(code),
                    (KeyCurve::Unnamed, Some(_)) => false,
                };
            signed && curve_listed
        })
}

/// A TLS 1.2 ServerHello: version 0x0303, `session_id`, the suite, no
/// compression, and `extensions`, with no extension block when there are
/// none (RFC 5246 §7.4.1.4).
fn encode_server_hello(
    random: &[u8; 32],
    session_id: &[u8],
    suite: Tls12CipherSuite,
    extensions: &[(u16, Vec<u8>)],
) -> Result<Vec<u8>, Error> {
    encode(kind::SERVER_HELLO, |w| {
        w.u16(ProtocolVersion::Tls12.code());
        w.bytes(random);
        w.vec8(|w| w.bytes(session_id));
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
                    opener,
                    reply,
                } = *state;
                cx.read_key12 = Some(opener);
                Ok(server_phase(WaitFinished {
                    core,
                    master,
                    reply,
                }))
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }
}

fn server_phase(state: impl Into<State>) -> Phase {
    Phase::Server12(state.into())
}

/// What becomes of the session after the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Issue {
    /// Nothing: no extended master secret, or nowhere to keep it.
    None,
    /// A ticket, in a NewSessionTicket before the server's
    /// `change_cipher_spec` (RFC 5077 §3.3).
    Ticket,
    /// The session cache, under the ID the ServerHello sent.
    Cache([u8; SESSION_ID_LEN]),
}

/// What every state after the server's first flight carries.
pub(crate) struct Core {
    config: Arc<ServerConfig>,
    suite: Tls12CipherSuite,
    client_random: [u8; 32],
    server_random: [u8; 32],
    /// Every handshake message so far.
    messages: Vec<u8>,
    extended_master_secret: bool,
    encrypt_then_mac: bool,
    /// The ClientHello's `client_version`, which an RSA pre-master secret
    /// starts with (RFC 5246 §7.4.7.1).
    client_version: u16,
    /// The client's `server_name`, which chose the certificates.
    server_name: Option<String>,
    issue: Issue,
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

    /// The server's sealer and the client's opener under `master`.
    fn keys(
        &self,
        master: &MasterSecret,
        cx: &mut Context<'_>,
    ) -> Result<(Sealer12, Opener12), Error> {
        keys_for(
            self.suite,
            self.encrypt_then_mac,
            master,
            &self.client_random,
            &self.server_random,
            false,
            cx,
        )
    }

    /// The RSA key of the candidate certificate at `index`, which the
    /// ServerHello's certificate came from: among the extended
    /// certificates, or the set the client's name chose.
    fn rsa_key(&self, index: usize) -> Result<&RsaPrivateKey, Error> {
        let certified = match self.config.extended() {
            Some(extended) => extended
                .certificates
                .get(index)
                .map(ExtendedCertificate::certified),
            None => self
                .config
                .certificates_for(self.server_name.as_deref())?
                .candidates
                .get(index),
        };
        match certified.map(CertifiedKey::key) {
            Some(PrivateKey::Rsa(key)) => Ok(key),
            _ => Err(Error::InvalidConfig),
        }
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
            .verify(end_entity, intermediates, &[], None, cx.now)?;
        self.exchange.core.messages.extend_from_slice(encoded);
        self.exchange.client = Some(ClientIdentity {
            chain,
            key,
            requested: self.requested,
        });
        Ok(server_phase(self.exchange))
    }
}

/// The server's half of the key exchange, waiting for the client's.
enum ServerKx {
    Ecdhe(KeyShare),
    /// The index of the candidate certificate whose RSA key decrypts.
    Rsa(usize),
    Psk,
    EcdhePsk(KeyShare),
    RsaPsk(usize),
    /// The key pair made for this handshake, which the client's value
    /// consumes.
    Dhe(dhe::Ephemeral),
    DhePsk(dhe::Ephemeral),
}

pub(crate) struct WaitClientKeyExchange {
    core: Core,
    exchange: ServerKx,
    client: Option<ClientIdentity>,
}

impl WaitClientKeyExchange {
    /// The client's half completes the key exchange: the pre-master secret
    /// its kind gives, the master secret, extended over the transcript so
    /// far when both sides offered it, and both directions' record keys.
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let Self {
            mut core,
            exchange,
            client,
        } = self;
        let message = ClientKeyExchange::decode(core.suite.key_exchange(), body)?;
        let premaster = match exchange {
            ServerKx::Ecdhe(share) => Premaster::Shared(share.complete(message.exchange)?),
            ServerKx::Rsa(index) => Premaster::Rsa(decrypt_premaster(
                core.rsa_key(index)?,
                message.exchange,
                core.client_version,
                cx.rng,
            )?),
            ServerKx::Psk => {
                let psk = pre_shared_key(&core, message.psk_identity, cx)?;
                let zeros = Zeroizing::new(alloc::vec![0u8; psk.len()]);
                Premaster::Psk(psk_premaster(&zeros, &psk)?)
            }
            ServerKx::EcdhePsk(share) => {
                let psk = pre_shared_key(&core, message.psk_identity, cx)?;
                let shared = share.complete(message.exchange)?;
                Premaster::Psk(psk_premaster(shared.as_bytes(), &psk)?)
            }
            ServerKx::RsaPsk(index) => {
                let psk = pre_shared_key(&core, message.psk_identity, cx)?;
                let rsa = decrypt_premaster(
                    core.rsa_key(index)?,
                    message.exchange,
                    core.client_version,
                    cx.rng,
                )?;
                Premaster::Psk(psk_premaster(rsa.as_bytes(), &psk)?)
            }
            ServerKx::Dhe(ephemeral) => Premaster::Dh(agree(ephemeral, message.exchange)?),
            ServerKx::DhePsk(ephemeral) => {
                let psk = pre_shared_key(&core, message.psk_identity, cx)?;
                let z = agree(ephemeral, message.exchange)?;
                Premaster::Psk(psk_premaster(z.as_bytes(), &psk)?)
            }
        };
        core.messages.extend_from_slice(encoded);
        let master = master_secret_of(
            core.suite,
            core.extended_master_secret,
            premaster.as_bytes(),
            &core.messages,
            &core.client_random,
            &core.server_random,
        )?;
        drop(premaster);
        cx.log("CLIENT_RANDOM", master.as_bytes());
        let (sealer, opener) = core.keys(&master, cx)?;
        let next = WaitChangeCipherSpec {
            core,
            master,
            opener,
            reply: Some(sealer),
        };
        Ok(match client {
            Some(client) => server_phase(WaitClientCertificateVerify { next, client }),
            None => server_phase(next),
        })
    }
}

/// `Z` of the server's key pair, which it consumes, with the client's
/// value `yc`, checked in full first (RFC 7919 §4).
fn agree(ephemeral: dhe::Ephemeral, yc: &[u8]) -> Result<dh::SharedSecret, Error> {
    let group = ephemeral.group().ok_or(Error::KeyExchange)?;
    let peer = dhe::peer_key(group, yc)?;
    ephemeral.agree(&peer)
}

/// The key under the client's PSK identity, which the connection records;
/// for an identity the server does not have, a random one, so the
/// handshake goes on as with a wrong key and the client's Finished fails
/// (RFC 4279 §2).
fn pre_shared_key(
    core: &Core,
    identity: Option<&[u8]>,
    cx: &mut Context<'_>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let identity = identity.ok_or(Error::DecodeError)?;
    let key = psk_or_stand_in(&core.config, core.config.psk_for(identity), cx.rng)?;
    cx.session.psk_identity = Some(identity.to_vec());
    Ok(key)
}

/// The key `found` under the client's identity, or a random stand-in for
/// an identity the server does not have, drawn either way and as long as
/// the first configured key. The pre-master secret is then as long whether the
/// identity exists or not, and so is the PRF's work over it: a stand-in of
/// another length changes the blocks HMAC hashes, and with them the time
/// the server takes to answer. Several configured keys of different
/// lengths still show which length an identity's key has.
///
/// # Errors
///
/// [`Error::Random`] when `rng` fails.
pub(crate) fn psk_or_stand_in(
    config: &ServerConfig,
    found: Option<&ExternalPsk>,
    rng: &mut dyn Rng,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut key = Zeroizing::new(alloc::vec![0u8; config.stand_in_psk_len()]);
    rng.fill_bytes(&mut key).map_err(|_| Error::Random)?;
    if let Some(psk) = found {
        key.zeroize();
        key.clear();
        key.extend_from_slice(psk.key());
    }
    Ok(key)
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
        cx.session.peer_certificates = self.client.chain.into();
        Ok(server_phase(self.next))
    }
}

pub(crate) struct WaitChangeCipherSpec {
    core: Core,
    master: MasterSecret,
    opener: Opener12,
    /// The server's sealer, for the reply to the client's Finished after a
    /// full handshake; `None` after an abbreviated one, whose reply came
    /// first.
    reply: Option<Sealer12>,
}

pub(crate) struct WaitFinished {
    core: Core,
    master: MasterSecret,
    reply: Option<Sealer12>,
}

impl WaitFinished {
    /// The client's Finished; after a full handshake, then the session's
    /// ticket or cache entry, and the server's `change_cipher_spec` and
    /// Finished.
    fn handle(self, body: &[u8], encoded: &[u8], cx: &mut Context<'_>) -> Result<Phase, Error> {
        let Self {
            mut core,
            master,
            reply,
        } = self;
        master.check_finished(FinishedLabel::Client, core.hash().as_bytes(), body)?;
        if let Some(sealer) = reply {
            core.messages.extend_from_slice(encoded);
            keep_session(&mut core, &master, cx)?;
            cx.out.change_cipher_spec12(sealer)?;
            let verify_data = master.verify_data(FinishedLabel::Server, core.hash().as_bytes())?;
            cx.out.handshake(&encode_finished(&verify_data)?);
        }
        Ok(Phase::Connected12(Box::new(Traffic12 {
            master,
            client_random: core.client_random,
            server_random: core.server_random,
        })))
    }
}

/// Keeps the session the full handshake made, as its ServerHello said: in
/// a ticket sent now, before the server's `change_cipher_spec` (RFC 5077
/// §3.3), or in the session cache. A ticket that cannot be sealed, as for
/// a client chain too long for one, goes as an empty ticket, which RFC
/// 5077 §3.3 allows.
fn keep_session(core: &mut Core, master: &MasterSecret, cx: &mut Context<'_>) -> Result<(), Error> {
    if core.issue == Issue::None {
        return Ok(());
    }
    let session = Session12 {
        suite: core.suite,
        master: master.duplicate(),
        issued: cx.now,
        lifetime: core.config.ticket_lifetime(),
        server_name: cx.session.server_name.clone(),
        psk_identity: cx.session.psk_identity.clone(),
        peer_chain: cx.session.peer_certificates.clone(),
    };
    match core.issue {
        Issue::Ticket => {
            let ticket = match core.config.ticket_keys() {
                Some(keys) => match session.seal(keys, cx.rng) {
                    Ok(ticket) => ticket,
                    Err(Error::InvalidConfig) => Vec::new(),
                    Err(error) => return Err(error),
                },
                None => Vec::new(),
            };
            let message = NewSessionTicket12 {
                lifetime_hint: session.lifetime,
                ticket: &ticket,
            }
            .encode()?;
            core.send(&message, cx)
        }
        Issue::Cache(id) => {
            if let Some(cache) = core.config.session_cache() {
                cache.put(id, Cached::Tls12(session));
                cx.session.cached_id = Some(id);
            }
            Ok(())
        }
        Issue::None => Ok(()),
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
