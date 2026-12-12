//! The client's handshake (RFC 9846 §4, Appendix A.1) as a state machine
//! whose states are types.
//!
//! ```text
//! start ─ClientHello [+0-RTT]→ WaitServerHello ─HelloRetryRequest→ WaitServerHello (retried)
//!   WaitServerHello ─ServerHello→ WaitEncryptedExtensions
//!   WaitEncryptedExtensions ─EncryptedExtensions→ WaitCertificateOrRequest
//!   WaitEncryptedExtensions ─EncryptedExtensions (resumed)→ WaitFinished
//!   WaitCertificateOrRequest ─CertificateRequest→ WaitCertificate
//!   WaitCertificateOrRequest ─Certificate→ WaitCertificateVerify
//!   WaitCertificate ─Certificate→ WaitCertificateVerify
//!   WaitCertificateVerify ─CertificateVerify→ WaitFinished
//!   WaitFinished ─Finished→ connected, after [EndOfEarlyData,] [Certificate, CertificateVerify,] Finished
//! ```
//!
//! Each state takes only its own message: any other is
//! `unexpected_message`, so no message can be skipped or reordered. A
//! client with a session store offers one ticket it holds for its server
//! name, with its binder (§4.3.11), and, when the configuration and the
//! ticket allow it, 0-RTT data (§4.3.10); a client with an external
//! pre-shared key offers it too, after the ticket. A server that takes
//! either authenticates with its PSK instead of a certificate.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_x509::Certificate;

use crate::codec::{CodeSet, Writer};
use crate::config::MAX_RECORD_SIZE_LIMIT;
use crate::connection::{Context, EarlyData, Phase, Traffic};
use crate::extension::{
    self, ALPN, CERTIFICATE_AUTHORITIES, COOKIE, EARLY_DATA, EC_POINT_FORMATS, ENCRYPT_THEN_MAC,
    EXTENDED_MASTER_SECRET, KEY_SHARE, MAX_FRAGMENT_LENGTH, POST_HANDSHAKE_AUTH, PRE_SHARED_KEY,
    PSK_DHE_KE, PSK_KE, PSK_KEY_EXCHANGE_MODES, RECORD_SIZE_LIMIT, RENEGOTIATION_INFO, SERVER_NAME,
    SESSION_TICKET, SIGNATURE_ALGORITHMS, STATUS_REQUEST, SUPPORTED_GROUPS, SUPPORTED_VERSIONS,
    TLS13, offered_psk_binders_len, read_certificate_status, read_cookie, read_empty,
    read_group_list, read_max_fragment_length, read_protocols, read_record_size_limit,
    read_scheme_list, read_selected_group, read_selected_identity, read_server_share,
    selected_version, write_offered_psks, write_protocols, write_server_name,
    write_supported_versions_client, write_u16_list,
};
use crate::group::KeyShare;
use crate::message::{
    CertificateMessage, CertificateRequest, CertificateVerify, DOWNGRADE_SENTINELS,
    LEGACY_HELLO_VERSION, ServerHello, decode_encrypted_extensions, encode, encode_certificate,
    encode_certificate_verify, encode_end_of_early_data, encode_finished, kind,
};
use crate::signature::{Signer, certificate_verify_content};
use crate::tls12;
use crate::{
    CipherSuite, ClientConfig, EarlySecret, Error, ExternalPsk, FinishedKey, HandshakeSecret,
    NamedGroup, ProtocolVersion, PskKind, SignatureScheme, Ticket, Tls12Session, TrafficSecret,
    Transcript, UnixTime,
};
use oxi_ssl_rand::Rng;

/// What the ClientHello said that the server's answer is checked against.
struct Offer {
    random: [u8; 32],
    session_id: Vec<u8>,
    /// The TLS 1.3 suites, in the order the first ClientHello listed them,
    /// which a second one keeps (§4.2.2).
    suites: Vec<CipherSuite>,
    /// The types of the extensions the ClientHello carried, its GREASE
    /// ones aside, so a server that answers one is refused.
    extensions: Vec<u16>,
    grease: Option<Grease>,
}

/// RFC 8701's reserved values a ClientHello carries when the configuration
/// asks for them, as `s_client -grease` places them: one first among the
/// suites, the groups, the versions and the key shares (a share of one
/// zero byte), one last among the signature schemes, and two extensions
/// last, the first empty and the second of one zero byte. They are drawn
/// once a connection, and a second ClientHello keeps them (§3.1), all but
/// the key share.
#[derive(Clone, Copy, Debug)]
struct Grease {
    suite: u16,
    group: u16,
    scheme: u16,
    version: u16,
    extensions: [u16; 2],
    share: bool,
}

impl Grease {
    fn draw(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut bytes = [0u8; 6];
        rng.fill_bytes(&mut bytes).map_err(|_| Error::Random)?;
        let value = |byte: u8| u16::from((byte & 0xf0) | 0x0a) * 0x0101;
        let first = value(bytes[4]);
        let mut second = value(bytes[5]);
        // An extension type may come once (RFC 8701 §3.1).
        if second == first {
            second ^= 0x1010;
        }
        Ok(Self {
            suite: value(bytes[0]),
            group: value(bytes[1]),
            scheme: value(bytes[2]),
            version: value(bytes[3]),
            extensions: [first, second],
            share: true,
        })
    }

    /// Writes the two extensions.
    fn write_extensions(&self, w: &mut Writer) {
        extension::write(w, self.extensions[0], |_| {});
        extension::write(w, self.extensions[1], |w| w.u8(0));
    }
}

/// One key share and the public half the ClientHello carried.
struct Share {
    private: KeyShare,
    public: Vec<u8>,
}

/// A pre-shared key a ClientHello offers (§4.3.11): a ticket from the
/// session store, or the configured external key.
enum OfferedPsk {
    Ticket(Ticket),
    External(Arc<ExternalPsk>),
}

impl OfferedPsk {
    fn identity(&self) -> &[u8] {
        match self {
            Self::Ticket(ticket) => &ticket.identity,
            Self::External(psk) => psk.identity(),
        }
    }

    /// The `obfuscated_ticket_age` the ClientHello gives it: 0 for an
    /// external key (§4.3.11).
    fn obfuscated_age(&self, now: UnixTime) -> u32 {
        match self {
            Self::Ticket(ticket) => ticket.obfuscated_age(now),
            Self::External(_) => 0,
        }
    }

    /// A suite of its hash, which its binder and early secret are
    /// computed under.
    fn suite(&self) -> CipherSuite {
        match self {
            Self::Ticket(ticket) => ticket.suite,
            Self::External(psk) => psk.suite(),
        }
    }

    fn secret(&self) -> &[u8] {
        match self {
            Self::Ticket(ticket) => ticket.psk.as_bytes(),
            Self::External(psk) => psk.key(),
        }
    }

    fn kind(&self) -> PskKind {
        match self {
            Self::Ticket(_) => PskKind::Resumption,
            Self::External(_) => PskKind::External,
        }
    }
}

/// The pre-shared keys the ClientHello offers, in its order, each with the
/// early secret its binder came from.
struct Resumption {
    psks: Vec<(OfferedPsk, EarlySecret)>,
}

/// Sends the first ClientHello, with a ticket from the session store and
/// 0-RTT keys when it offers 0-RTT data.
pub(crate) fn start(config: Arc<ClientConfig>, cx: &mut Context<'_>) -> Result<State, Error> {
    let mut random = [0u8; 32];
    cx.rng.fill_bytes(&mut random).map_err(|_| Error::Random)?;
    let tls13 = config.offers(ProtocolVersion::Tls13);
    let ticket = take_ticket(&config, cx.now).filter(|_| tls13);
    // A TLS 1.2 session goes in the session ID: its own ID, or for a
    // ticket a fresh one the server echoes when it takes the ticket (RFC
    // 5077 §3.4).
    let session12 = match ticket {
        None => take_session12(&config, cx.now),
        Some(_) => None,
    };
    let mut session_id = Vec::new();
    match &session12 {
        Some(session) if !session.id.is_empty() => session_id.clone_from(&session.id),
        Some(_) => session_id.resize(32, 0),
        None if tls13 && config.middlebox_compatibility() => session_id.resize(32, 0),
        None => {}
    }
    if session12
        .as_ref()
        .is_none_or(|session| session.id.is_empty())
    {
        cx.rng
            .fill_bytes(&mut session_id)
            .map_err(|_| Error::Random)?;
    }
    let mut shares = Vec::new();
    for &group in config.key_shares().iter().filter(|_| tls13) {
        let (private, public) = KeyShare::generate(group, cx.rng)?;
        shares.push(Share { private, public });
    }
    let early_data = ticket
        .as_ref()
        .is_some_and(|ticket| early_data_viable(&config, ticket));
    let grease = match config.grease() {
        true => Some(Grease::draw(cx.rng)?),
        false => None,
    };
    let mut offer = Offer {
        random,
        session_id,
        suites: tls13_suites(&config, ticket.as_ref()),
        extensions: Vec::new(),
        grease,
    };
    // The ticket first, then the external key, as OpenSSL's client orders
    // them; 0-RTT data goes only under the first (§4.3.10).
    let psks: Vec<OfferedPsk> = ticket
        .map(OfferedPsk::Ticket)
        .into_iter()
        .chain(config.tls13_psk().cloned().map(OfferedPsk::External))
        .collect();
    let (mut hello, extensions) = encode_client_hello(
        &config,
        &offer,
        &shares,
        None,
        (&psks, cx.now, early_data),
        session12.as_ref(),
    )?;
    offer.extensions = extensions;
    let resumption = match psks.is_empty() {
        true => None,
        false => Some(fill_binders(&mut hello, psks, None)?),
    };
    cx.out.first_client_hello(&hello)?;
    let mut transcript = Transcript::new();
    transcript.add(&hello);
    cx.session.client_random = random;
    cx.session.server_name = config.server_name().map(String::from);
    if let Some(resumption) = resumption.as_ref().filter(|_| early_data) {
        start_early_data(&config, resumption, &hello, cx)?;
    }
    Ok(State::ServerHello(Box::new(WaitServerHello {
        config,
        offer,
        shares,
        transcript,
        retry_suite: None,
        resumption,
        session12,
    })))
}

/// A ticket from the session store that the ClientHello can offer: still
/// valid, and with the hash of a suite the client offers (§4.7.1). Tickets
/// that are not are dropped.
fn take_ticket(config: &ClientConfig, now: UnixTime) -> Option<Ticket> {
    let store = config.session_store()?;
    while let Some(ticket) = store.take(config.server_name()) {
        let hash_offered = config
            .cipher_suites()
            .iter()
            .any(|suite| suite.hash() == ticket.suite.hash());
        if ticket.is_valid_at(now) && hash_offered {
            return Some(ticket);
        }
    }
    None
}

/// A TLS 1.2 session from the session store that the ClientHello can
/// offer: still valid, of a suite the client offers, and, for a ticket,
/// with tickets on. Sessions that are not are dropped. A client without
/// the extended master secret offers none, as every session kept has it
/// (RFC 7627 §5.3).
fn take_session12(config: &ClientConfig, now: UnixTime) -> Option<Tls12Session> {
    if !config.offers(ProtocolVersion::Tls12) || !config.extended_master_secret() {
        return None;
    }
    let store = config.session_store()?;
    while let Some(session) = store.take_tls12(config.server_name()) {
        let usable = session.is_valid_at(now)
            && config.offers_tls12_suite(session.state.suite)
            && (session.ticket.is_none() || config.tls12_session_tickets());
        if usable {
            return Some(session);
        }
    }
    None
}

/// Whether to offer 0-RTT data with `ticket`: the configuration asks for
/// it, the ticket allows it, the ticket's suite and ALPN protocol, if any,
/// are offered, since 0-RTT data goes under them (§4.3.10), and the
/// client sends the name the server acknowledged in the ticket's session,
/// if it did (§4.6.1), as OpenSSL decides.
fn early_data_viable(config: &ClientConfig, ticket: &Ticket) -> bool {
    config.early_data()
        && ticket.max_early_data > 0
        && ticket.early_data_goes_to(config.server_name())
        && config.cipher_suites().contains(&ticket.suite)
        && ticket.alpn.as_ref().is_none_or(|alpn| {
            config
                .alpn_protocols()
                .iter()
                .any(|offered| offered == alpn)
        })
}

/// Derives the 0-RTT keys from the first ClientHello and puts the record
/// writer under them, after the compatibility `change_cipher_spec`, which
/// goes right after a ClientHello that offers 0-RTT data (Appendix E.4).
/// The data goes under the first PSK offered, which is a ticket.
fn start_early_data(
    config: &ClientConfig,
    resumption: &Resumption,
    hello: &[u8],
    cx: &mut Context<'_>,
) -> Result<(), Error> {
    let Some((OfferedPsk::Ticket(ticket), early)) = resumption.psks.first() else {
        return Ok(());
    };
    let mut transcript = Transcript::new();
    transcript.select(ticket.suite)?;
    transcript.add(hello);
    let hash = transcript.hash()?;
    let early_traffic = early.client_early_traffic_secret(&hash)?;
    let exporter = early.early_exporter_secret(&hash)?;
    // In the order OpenSSL's client logs them.
    cx.log("EARLY_EXPORTER_SECRET", exporter.as_bytes());
    cx.log("CLIENT_EARLY_TRAFFIC_SECRET", early_traffic.as_bytes());
    if config.middlebox_compatibility() {
        cx.out.change_cipher_spec()?;
    }
    cx.out
        .set_record_limit(ticket.record_size_limit.map(usize::from));
    cx.out.set_keys(&early_traffic)?;
    cx.session.early_data = EarlyData::Offered;
    cx.session.early_open = true;
    cx.session.early_data_left = usize::try_from(ticket.max_early_data).unwrap_or(usize::MAX);
    cx.session.early_exporter = Some(exporter);
    Ok(())
}

/// Ends the client's 0-RTT data: the server refused it, or the client
/// gave up its ticket.
fn refuse_early_data(cx: &mut Context<'_>) {
    if cx.session.early_data == EarlyData::Offered {
        cx.session.early_data = EarlyData::Rejected;
    }
    cx.session.early_open = false;
}

/// Fills the binders of the PSKs the ClientHello `hello` offers, in its
/// order, each over the transcript `prefix` holds (the first ClientHello
/// and a HelloRetryRequest, §4.3.11.2) or else its own hash's, and the
/// ClientHello cut before its binders; returns them with their early
/// secrets.
fn fill_binders(
    hello: &mut [u8],
    psks: Vec<OfferedPsk>,
    prefix: Option<&Transcript>,
) -> Result<Resumption, Error> {
    let cut = hello
        .len()
        .checked_sub(offered_psk_binders_len(
            psks.iter().map(|psk| psk.suite().hash_len()),
        ))
        .ok_or(Error::InvalidConfig)?;
    let mut at = cut + 2;
    let mut filled = Vec::with_capacity(psks.len());
    for psk in psks {
        let suite = psk.suite();
        let (partial, binders) = hello.split_at_mut(cut);
        let hash = match prefix {
            Some(transcript) => transcript.hash_with(partial)?,
            None => {
                let mut transcript = Transcript::new();
                transcript.select(suite)?;
                transcript.hash_with(partial)?
            }
        };
        let early = EarlySecret::new(suite, Some(psk.secret()));
        let binder = early
            .binder_key(psk.kind())?
            .finished_key()?
            .verify_data(&hash)?;
        let start = at - cut + 1;
        binders
            .get_mut(start..start + suite.hash_len())
            .ok_or(Error::InvalidConfig)?
            .copy_from_slice(binder.as_bytes());
        at += 1 + suite.hash_len();
        filled.push((psk, early));
    }
    Ok(Resumption { psks: filled })
}

/// The first ClientHello of a connection to a server that takes `ticket`,
/// offered alone, with its binder filled in: for tests that rewrite a
/// ClientHello.
#[cfg(test)]
pub(crate) fn fill_ticket_binder(hello: &mut [u8], ticket: Ticket) -> Result<(), Error> {
    fill_binders(hello, alloc::vec![OfferedPsk::Ticket(ticket)], None).map(drop)
}

/// Whether `name` is an IPv4 or IPv6 literal, which `server_name` may not
/// carry (RFC 6066 §3).
fn is_ip_literal(name: &str) -> bool {
    name.contains(':')
        || (name.split('.').count() == 4 && name.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// The TLS 1.3 suites a first ClientHello offers: the configured ones in
/// their order, except that with a ticket its own suite comes first and the
/// others of its hash next, and without one the suites of the external
/// key's hash come first. A server that follows the client's order, as
/// OpenSSL's does, then picks a suite the PSK resumes (§4.3.11) and a
/// ticket's 0-RTT data was sent under (§4.3.10), where the configured order
/// alone, ChaCha20-Poly1305 first by default, would lose both with a ticket
/// or a key of SHA-384, such as a session file `s_client` wrote. An
/// external key carries no 0-RTT data, so only its hash counts, and a
/// SHA-256 key keeps ChaCha20-Poly1305 first.
fn tls13_suites(config: &ClientConfig, ticket: Option<&Ticket>) -> Vec<CipherSuite> {
    let mut suites = config.cipher_suites().to_vec();
    let own = ticket.map(|ticket| ticket.suite);
    let hash = own
        .or_else(|| config.tls13_psk().map(|psk| psk.suite()))
        .map(CipherSuite::hash);
    suites.sort_by_key(|&suite| (Some(suite) != own, Some(suite.hash()) != hash));
    suites
}

/// Writes a ClientHello, and returns it with the types of its extensions.
/// The PSKs go in `pre_shared_key`, last (§4.3.11), with binders of zeros
/// that [`fill_binders`] fills in, and with `early_data` when the third
/// value says so. A TLS 1.2 session's ticket goes in `session_ticket` (RFC
/// 5077 §3.2).
fn encode_client_hello(
    config: &ClientConfig,
    offer: &Offer,
    shares: &[Share],
    cookie: Option<&[u8]>,
    (psks, now, early_data): (&[OfferedPsk], UnixTime, bool),
    session12: Option<&Tls12Session>,
) -> Result<(Vec<u8>, Vec<u16>), Error> {
    let mut types = Vec::new();
    let tls13 = config.offers(ProtocolVersion::Tls13);
    let tls12 = config.offers(ProtocolVersion::Tls12);
    let tls13_suites = offer
        .suites
        .iter()
        .map(|suite| suite.code())
        .filter(|_| tls13);
    let tls12_suites = config
        .tls12_cipher_suites()
        .map(|suite| suite.code())
        .filter(|_| tls12);
    // A client of TLS 1.2 alone offers what TLS 1.2 runs: its ECDHE
    // groups and the point formats only with an ECC suite (RFC 8422 §4),
    // its FFDHE groups only with a DHE suite (RFC 7919 §3), and its TLS 1.2
    // signature schemes, as OpenSSL's `-tls1_2` client does.
    let ecc = tls13
        || config.tls12_cipher_suites().any(|suite| {
            suite.key_exchange().uses_ecdhe()
                || suite.authentication() == crate::Tls12Authentication::Ecdsa
        });
    let ffdhe = config.lists_ffdhe();
    let groups = config.groups().iter().copied().filter(|&group| {
        tls13 || (ecc && tls12::client::is_tls12_group(group)) || (ffdhe && group.ffdhe().is_some())
    });
    let listed = groups.clone().next().is_some();
    let grease = offer.grease;
    let schemes = config
        .signature_schemes()
        .iter()
        .filter(|scheme| tls13 || scheme.is_supported_tls12())
        .map(|scheme| scheme.code())
        .chain(grease.map(|grease| grease.scheme));
    let hello = encode(kind::CLIENT_HELLO, |w| {
        w.u16(LEGACY_HELLO_VERSION);
        w.bytes(&offer.random);
        w.vec8(|w| w.bytes(&offer.session_id));
        let suites = grease.map(|grease| grease.suite).into_iter();
        let fallback = config.fallback_scsv().then_some(tls12::FALLBACK_SCSV);
        write_u16_list(
            w,
            suites
                .chain(tls13_suites)
                .chain(tls12_suites)
                .chain(fallback),
        );
        w.vec8(|w| w.u8(0));
        w.vec16(|w| {
            if let Some(name) = config.server_name().filter(|name| !is_ip_literal(name)) {
                write_server_name(w, name.as_bytes());
                types.push(SERVER_NAME);
            }
            if tls12 {
                // An empty renegotiation_info (RFC 5746 §3.4), and the one
                // point format left (RFC 8422 §5.1.2).
                extension::write(w, RENEGOTIATION_INFO, |w| w.u8(0));
                types.push(RENEGOTIATION_INFO);
                if ecc {
                    extension::write(w, EC_POINT_FORMATS, |w| w.vec8(|w| w.u8(0)));
                    types.push(EC_POINT_FORMATS);
                }
            }
            if listed {
                extension::write(w, SUPPORTED_GROUPS, |w| {
                    let first = grease.map(|grease| grease.group).into_iter();
                    write_u16_list(w, first.chain(groups.map(|group| group.code())));
                });
                types.push(SUPPORTED_GROUPS);
            }
            if tls12 && config.tls12_session_tickets() {
                let ticket = session12.and_then(|session| session.ticket.as_deref());
                extension::write(w, SESSION_TICKET, |w| w.bytes(ticket.unwrap_or_default()));
                types.push(SESSION_TICKET);
            }
            if config.status_request() {
                extension::write_status_request(w);
                types.push(STATUS_REQUEST);
            }
            if tls12 && config.encrypt_then_mac() {
                extension::write(w, ENCRYPT_THEN_MAC, |_| {});
                types.push(ENCRYPT_THEN_MAC);
            }
            if tls12 && config.extended_master_secret() {
                extension::write(w, EXTENDED_MASTER_SECRET, |_| {});
                types.push(EXTENDED_MASTER_SECRET);
            }
            extension::write(w, SIGNATURE_ALGORITHMS, |w| write_u16_list(w, schemes));
            types.push(SIGNATURE_ALGORITHMS);
            if !config.alpn_protocols().is_empty() {
                extension::write(w, ALPN, |w| {
                    write_protocols(w, config.alpn_protocols().iter().map(Vec::as_slice));
                });
                types.push(ALPN);
            }
            if let Some(code) = config.max_fragment_length() {
                extension::write(w, MAX_FRAGMENT_LENGTH, |w| w.u8(code));
                types.push(MAX_FRAGMENT_LENGTH);
            }
            if let Some(limit) = config.record_size_limit() {
                extension::write(w, RECORD_SIZE_LIMIT, |w| w.u16(limit));
                types.push(RECORD_SIZE_LIMIT);
            }
            if !tls13 {
                if let Some(grease) = &grease {
                    grease.write_extensions(w);
                }
                return;
            }
            write_supported_versions_client(w, tls12, grease.map(|grease| grease.version));
            let grease_share = grease
                .filter(|grease| grease.share)
                .map(|grease| grease.group);
            extension::write(w, KEY_SHARE, |w| write_shares(w, grease_share, shares));
            types.extend([SUPPORTED_VERSIONS, KEY_SHARE]);
            if let Some(cookie) = cookie {
                extension::write(w, COOKIE, |w| w.vec16(|w| w.bytes(cookie)));
                types.push(COOKIE);
            }
            if config.post_handshake_auth() {
                extension::write(w, POST_HANDSHAKE_AUTH, |_| {});
            }
            if config.session_store().is_some() || config.tls13_psk().is_some() {
                extension::write(w, PSK_KEY_EXCHANGE_MODES, |w| {
                    w.vec8(|w| {
                        w.u8(PSK_DHE_KE);
                        if config.psk_ke() {
                            w.u8(PSK_KE);
                        }
                    });
                });
            }
            if !config.certificate_authorities().is_empty() {
                extension::write(w, CERTIFICATE_AUTHORITIES, |w| {
                    extension::write_authorities(w, config.certificate_authorities());
                });
            }
            if let Some(grease) = &grease {
                grease.write_extensions(w);
            }
            if !psks.is_empty() {
                if early_data {
                    extension::write(w, EARLY_DATA, |_| {});
                    types.push(EARLY_DATA);
                }
                let offered: Vec<(&[u8], u32, usize)> = psks
                    .iter()
                    .map(|psk| {
                        (
                            psk.identity(),
                            psk.obfuscated_age(now),
                            psk.suite().hash_len(),
                        )
                    })
                    .collect();
                write_offered_psks(w, &offered);
                types.push(PRE_SHARED_KEY);
            }
        });
    })?;
    Ok((hello, types))
}

/// Writes the key shares, after a GREASE share of one zero byte for the
/// group `grease` names.
fn write_shares(w: &mut Writer, grease: Option<u16>, shares: &[Share]) {
    w.vec16(|w| {
        if let Some(group) = grease {
            w.u16(group);
            w.vec16(|w| w.u8(0));
        }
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
    /// Whether the handshake may still turn out to be TLS 1.2: the client
    /// offered it and waits for its first ServerHello. A HelloRetryRequest
    /// settles TLS 1.3.
    pub(crate) fn may_be_tls12(&self) -> bool {
        match self {
            Self::ServerHello(state) => {
                state.retry_suite.is_none() && state.config.offers(ProtocolVersion::Tls12)
            }
            _ => false,
        }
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
            (Self::ServerHello(state), kind::SERVER_HELLO) => state.handle(body, encoded, cx),
            (Self::EncryptedExtensions(state), kind::ENCRYPTED_EXTENSIONS) => {
                state.handle(body, encoded, cx)
            }
            (Self::CertificateOrRequest(state), kind::CERTIFICATE_REQUEST) => {
                state.handle_request(body, encoded, cx)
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
    /// The PSKs the last ClientHello offered.
    resumption: Option<Resumption>,
    /// The TLS 1.2 session the ClientHello offered.
    session12: Option<Tls12Session>,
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
            // No supported_versions: a TLS 1.2 ServerHello, which the TLS
            // 1.2 state machine takes from here, unless a HelloRetryRequest
            // came first, which settled on TLS 1.3 (§4.2.4).
            if !is_retry && self.retry_suite.is_none() && self.config.offers(ProtocolVersion::Tls12)
            {
                let offer = self.into_tls12_offer()?;
                return tls12::client::server_hello(offer, &hello, encoded, cx);
            }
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
            let selected = extensions
                .get(PRE_SHARED_KEY)
                .map(read_selected_identity)
                .transpose()?;
            let share = extensions.get(KEY_SHARE);
            self.server_hello(suite, share, selected, encoded, cx)
        }
    }

    /// What the TLS 1.2 state machine checks a ServerHello against, and
    /// the ClientHello its transcript starts with. The key shares are
    /// dropped, and wiped with them.
    fn into_tls12_offer(self) -> Result<tls12::client::Offer, Error> {
        let client_hello = self
            .transcript
            .into_buffered()
            .ok_or(Error::UnexpectedMessage)?;
        Ok(tls12::client::Offer {
            config: self.config,
            random: self.offer.random,
            session_id: self.offer.session_id,
            extensions: self.offer.extensions,
            client_hello,
            session: self.session12,
        })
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
        // 0-RTT data ends with a HelloRetryRequest (§4.3.10), and a PSK
        // whose hash is not the suite's cannot be used (§4.2.2).
        refuse_early_data(cx);
        cx.out.clear_keys();
        let psks: Vec<OfferedPsk> = self
            .resumption
            .take()
            .map(|resumption| resumption.psks)
            .unwrap_or_default()
            .into_iter()
            .map(|(psk, _)| psk)
            .filter(|psk| psk.suite().hash() == suite.hash())
            .collect();
        if self.config.middlebox_compatibility() {
            cx.out.change_cipher_spec()?;
        }
        // The second ClientHello carries the share the server asked for.
        if let Some(grease) = &mut self.offer.grease {
            grease.share = false;
        }
        let (mut hello, extensions) = encode_client_hello(
            &self.config,
            &self.offer,
            &self.shares,
            cookie,
            (&psks, cx.now, false),
            self.session12.as_ref(),
        )?;
        if !psks.is_empty() {
            self.resumption = Some(fill_binders(&mut hello, psks, Some(&self.transcript))?);
        }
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
        share: Option<&[u8]>,
        selected: Option<u16>,
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        if self.retry_suite.is_some_and(|retried| retried != suite) {
            return Err(Error::IllegalParameter);
        }
        // The PSK the server took, checked as §4.3.11 asks: one of the
        // identities offered, a suite of the PSK's hash, and a key share
        // unless psk_ke was offered.
        let resumed = match selected {
            None => None,
            Some(index) => {
                let mut psks = self.resumption.take().ok_or(Error::IllegalParameter)?.psks;
                let index = usize::from(index);
                if index >= psks.len() {
                    return Err(Error::IllegalParameter);
                }
                let (psk, _) = psks.swap_remove(index);
                if psk.suite().hash() != suite.hash() {
                    return Err(Error::IllegalParameter);
                }
                if share.is_none() && !self.config.psk_ke() {
                    return Err(Error::IllegalParameter);
                }
                Some((index, psk))
            }
        };
        let shared = match share {
            Some(share) => {
                let entry = read_server_share(share)?;
                let index = self
                    .shares
                    .iter()
                    .position(|share| share.private.group().code() == entry.group)
                    .ok_or(Error::UnofferedGroup)?;
                let share = self.shares.swap_remove(index);
                let group = share.private.group();
                // The server has chosen the group, even if its share fails.
                cx.session.group = Some(group);
                Some((group, share.private.complete(entry.key_exchange)?))
            }
            None if resumed.is_some() => None,
            None => return Err(Error::MissingExtension),
        };
        self.shares.clear();
        let group = shared.as_ref().map(|(group, _)| *group);
        // A session that ran a post-quantum key exchange resumes only with
        // a fresh one of its kind.
        if let (Some((_, OfferedPsk::Ticket(ticket))), Some(group)) = (&resumed, group)
            && ticket.group.is_some_and(NamedGroup::is_post_quantum)
            && !group.is_post_quantum()
        {
            return Err(Error::IllegalParameter);
        }
        // Only the first identity carries 0-RTT data (§4.3.10).
        let first_taken = matches!(resumed, Some((0, _)));
        if resumed.is_none() {
            // The server took no PSK, and with it no 0-RTT data.
            self.resumption = None;
            refuse_early_data(cx);
        }

        self.transcript.select(suite)?;
        self.transcript.add(encoded);
        // The early secret of the suite the server chose, which may differ
        // from the ticket's in all but its hash, so the keys below are of
        // that suite's AEAD.
        let (early, psk) = match resumed {
            Some((_, psk)) => (EarlySecret::new(suite, Some(psk.secret())), Some(psk)),
            None => (EarlySecret::new(suite, None), None),
        };
        let handshake =
            early.into_handshake_secret(shared.as_ref().map(|(_, secret)| secret.as_bytes()))?;
        drop(shared);
        let hash = self.transcript.hash()?;
        let server = handshake.server_handshake_traffic_secret(&hash)?;
        let client = handshake.client_handshake_traffic_secret(&hash)?;
        // The client's handshake secret goes to the key log after the
        // server's Finished, where OpenSSL's client logs it, so a refused
        // server flight logs the server's secret alone, as OpenSSL's does.
        cx.log("SERVER_HANDSHAKE_TRAFFIC_SECRET", server.as_bytes());
        cx.read_key = Some(server.traffic_keys()?);
        cx.session.suite = Some(suite);
        cx.session.group = group;
        cx.session.version = Some(ProtocolVersion::Tls13);
        let keys = Keys {
            handshake,
            client_finished: client.finished_key()?,
            server_finished: server.finished_key()?,
        };
        // With 0-RTT data still open, the client's records stay under the
        // 0-RTT key until the server answers it.
        let early_pending = cx.session.early_open;
        if !early_pending {
            cx.out.set_keys(&client)?;
        }
        cx.session.resumed = psk.is_some();
        match &psk {
            Some(OfferedPsk::Ticket(ticket)) => {
                cx.session.origin_group = ticket.group;
                cx.session
                    .peer_certificates
                    .clone_from(&ticket.server_certificates);
            }
            Some(OfferedPsk::External(external)) => {
                cx.session.origin_group = group;
                cx.session.psk_identity = Some(external.identity().to_vec());
            }
            None => cx.session.origin_group = group,
        }
        Ok(client_phase(WaitEncryptedExtensions {
            shared: Shared {
                config: self.config,
                offer: self.offer,
                transcript: self.transcript,
                keys,
                resumed: psk.is_some(),
                first_taken,
                client_traffic: client,
                early_pending,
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
    /// Whether the server took a PSK.
    resumed: bool,
    /// Whether it took the first one offered, the only one 0-RTT data can
    /// go under.
    first_taken: bool,
    /// The client's handshake traffic secret, held for the key log until
    /// the server's Finished, and for the client's records while they are
    /// still under its 0-RTT key.
    client_traffic: TrafficSecret,
    /// Whether the client's records are still under its 0-RTT key.
    early_pending: bool,
}

/// The `max_fragment_length` a server answered with (RFC 6066 §4), which
/// must be the one the client offered; the offer itself the caller checks.
/// Both sides hold their records to it from here on.
///
/// # Errors
///
/// As for [`read_max_fragment_length`], and [`Error::IllegalParameter`]
/// for another length than the client's.
pub(crate) fn agreed_fragment_length(config: &ClientConfig, data: &[u8]) -> Result<usize, Error> {
    let (code, len) = read_max_fragment_length(data)?;
    if config.max_fragment_length() != Some(code) {
        return Err(Error::IllegalParameter);
    }
    Ok(len)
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
        match extensions.get(SERVER_NAME) {
            Some([]) => cx.session.server_name_acknowledged = true,
            Some(_) => return Err(Error::DecodeError),
            None => {}
        }
        if let Some(data) = extensions.get(SUPPORTED_GROUPS) {
            read_group_list(data)?;
        }
        if let Some(data) = extensions.get(MAX_FRAGMENT_LENGTH) {
            let len = agreed_fragment_length(&self.shared.config, data)?;
            cx.out.set_fragment_limit(len);
            cx.read_fragment_limit = Some(len);
        }
        // The server's limit holds the client's records from here on (RFC
        // 8449 §4); a limit over 2^14 + 1 is taken as 2^14 + 1. Once the
        // server agreed, the client's own limit holds the server's.
        let limit = extensions
            .get(RECORD_SIZE_LIMIT)
            .map(read_record_size_limit)
            .transpose()?;
        cx.session.peer_record_size_limit = limit;
        cx.out
            .set_record_limit(limit.map(|limit| usize::from(limit.min(MAX_RECORD_SIZE_LIMIT))));
        if limit.is_some() {
            cx.read_limit = self.shared.config.record_size_limit().map(usize::from);
        }
        match extensions.get(EARLY_DATA) {
            Some(data) => {
                read_empty(data)?;
                // The server took the ticket, the first identity
                // (§4.3.11), and the 0-RTT data the client offered.
                if !self.shared.first_taken {
                    return Err(Error::IllegalParameter);
                }
                cx.session.early_data = EarlyData::Accepted;
            }
            None => {
                refuse_early_data(cx);
                if self.shared.early_pending {
                    self.shared.early_pending = false;
                    cx.out.set_keys(&self.shared.client_traffic)?;
                }
            }
        }
        self.shared.transcript.add(encoded);
        cx.session.encrypted_extensions_read = true;
        if self.shared.resumed {
            Ok(client_phase(WaitFinished {
                shared: self.shared,
                request: None,
            }))
        } else {
            Ok(client_phase(WaitCertificateOrRequest {
                shared: self.shared,
            }))
        }
    }
}

pub(crate) struct WaitCertificateOrRequest {
    shared: Shared,
}

impl WaitCertificateOrRequest {
    fn handle_request(
        mut self,
        body: &[u8],
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Phase, Error> {
        let request = CertificateRequest::decode(body)?;
        if !request.context.is_empty() {
            return Err(Error::IllegalParameter);
        }
        let schemes = request
            .extensions
            .get(SIGNATURE_ALGORITHMS)
            .ok_or(Error::MissingExtension)?;
        let list = read_scheme_list(schemes)?;
        cx.session.requested_schemes = Some(list.iter().collect());
        cx.session.requested_authorities = crate::message::requested_authorities(&request)?;
        let schemes = list.iter().collect();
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
    let mut ocsp = Vec::with_capacity(message.entries.len());
    for entry in &message.entries {
        entry
            .extensions
            .check_offered(&shared.offer.extensions, &[])?;
        let status = entry
            .extensions
            .get(STATUS_REQUEST)
            .map(read_certificate_status)
            .transpose()?;
        ocsp.push(status.map(<[u8]>::to_vec));
        chain.push(Certificate::from_der(entry.cert_data).map_err(|_| Error::BadCertificate)?);
    }
    if ocsp.iter().all(Option::is_none) {
        ocsp.clear();
    }
    // A server always sends a certificate (§4.4.2.4).
    let Some((end_entity, intermediates)) = chain.split_first() else {
        return Err(Error::DecodeError);
    };
    let key = end_entity
        .public_key()
        .map_err(|_| Error::UnsupportedCertificate)?;
    shared.config.verifier().verify_with_key(
        end_entity,
        &key,
        intermediates,
        &ocsp,
        shared.config.server_name(),
        cx.now,
    )?;
    cx.session.ocsp_responses = ocsp;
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
        // A certificate-only scheme, such as rsa_pkcs1_sha256, never signs
        // a CertificateVerify (§4.3.3).
        let scheme = SignatureScheme::from_code(verify.scheme)
            .filter(|scheme| {
                scheme.is_supported() && self.shared.config.signature_schemes().contains(scheme)
            })
            .ok_or(Error::UnofferedSignatureScheme)?;
        let hash = self.shared.transcript.hash()?;
        let content = certificate_verify_content(Signer::Server, hash.as_bytes());
        scheme.verify(&self.key, &content, verify.signature)?;
        self.shared.transcript.add(encoded);
        cx.session.peer_scheme = Some(scheme);
        cx.session.peer_certificates = self.chain.into();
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
                    client_traffic,
                    early_pending,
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
        cx.log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client_traffic.as_bytes());
        cx.read_key = Some(server.traffic_keys()?);

        // The compatibility change_cipher_spec goes immediately before the
        // encrypted flight (Appendix D.4), as OpenSSL's client sends it; a
        // client that sent 0-RTT data or a second ClientHello sent it then.
        if config.middlebox_compatibility() {
            cx.out.change_cipher_spec()?;
        }

        // The 0-RTT data the server took ends with EndOfEarlyData under the
        // 0-RTT key (§4.6); the client's records then go under its
        // handshake key.
        if early_pending {
            let message = encode_end_of_early_data()?;
            cx.out.handshake(&message);
            transcript.add(&message);
            cx.out.set_keys(&client_traffic)?;
        }
        drop(client_traffic);
        cx.session.early_open = false;

        if request.is_some() {
            let certified = config.answer(
                true,
                cx.session.requested_schemes.as_deref().unwrap_or_default(),
                cx.session.requested_authorities.as_deref(),
                None,
            )?;
            let chain = certified.map_or(&[][..], |(certified, _)| certified.chain());
            let message = encode_certificate(&[], chain.iter().map(Certificate::to_der), &[])?;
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
        let finished = encode_finished(verify_data.as_bytes())?;
        cx.out.handshake(&finished);
        transcript.add(&finished);
        cx.log("CLIENT_TRAFFIC_SECRET_0", client.as_bytes());
        cx.out.set_keys(&client)?;
        let resumption = match config.session_store() {
            Some(_) => Some(main.resumption_secret(&transcript.hash()?)?),
            None => None,
        };
        Ok(Phase::Connected(Box::new(Traffic {
            read: server,
            write: client,
            exporter,
            resumption,
            transcript: config.post_handshake_auth().then_some(transcript),
            next_ticket: 0,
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
