//! Sessions in OpenSSL's session form, as `sess_id` reads, prints and
//! writes them and as `s_client` prints the sessions it saves.
//!
//! The form, the DER of `s_client -sess_out` under the PEM label `SSL
//! SESSION PARAMETERS`, is a SEQUENCE of a format version, 1; the protocol
//! version; the suite's two code bytes; the session ID, of at most 32
//! bytes; and the master secret, which in TLS 1.3 is the resumption PSK;
//! then fields under explicit context tags in ascending order (the TLS
//! library's `session_file` module has the table). Neither oracle documents
//! it; docs/research/cli-s-client-server.md records how 4.1.1's `sess_id`
//! reads and writes it.
//!
//! Unlike the TLS library's reader, which takes only what its client can
//! resume, this one takes what `sess_id` prints: any protocol version, a
//! failed verification, no extended master secret. It writes a session back
//! as 4.1.1 does: the session ID context and the group always, the other
//! numbers only when they are not 0. It reads a start time or timeout of 0
//! as none given, now and 3 seconds, and keeps the others as 4.1.1 does,
//! in nanoseconds in 64 bits, wrapping. Beside the
//! library's table it takes tag 17, the code of the `max_fragment_length`
//! agreed (RFC 6066 §4), which 4.1.1's `s_client` saves and `sess_id -text`
//! does not print. It refuses a suite the TLS library has no name for and
//! the tags OpenSSL's clients never write (11, 12, 18, and 20 on), where
//! 4.1.1 reads some of them, and, as 4.1.1 does, passes over bytes after
//! the session.
//!
//! A session file is read to [`MOST`] bytes at most, where the oracles read
//! a PEM session to its end line and a DER one to its length.

use std::io::Read;
use std::sync::Mutex;

use oxi_ssl::asn1::{Class, OctetString, Reader, Writer};
use oxi_ssl::tls::{
    CipherSuite, ExternalPsk, MemorySessionStore, SavedSession, SessionStore, Ticket, Tls12Session,
};
use oxi_ssl::x509::{Certificate, VerifyErrorKind};
use zeroize::Zeroizing;

use crate::commands::hexdump;
use crate::net::hello;

/// The PEM label of a session.
pub const LABEL: &str = "SSL SESSION PARAMETERS";

/// The most bytes a session file is read to. A session holds one peer
/// certificate, which as PEM is under 128 KiB even with SLH-DSA's largest
/// signature, so a longer file holds no session `sess_id` takes; reading
/// stops there rather than take what an endless file or stdin gives.
pub const MOST: u64 = 1 << 20;

/// A session file read whole into a buffer wiped on drop; `None` when it
/// does not read or holds more than [`MOST`] bytes.
pub fn read(reader: impl Read) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = crate::keys::file::read_secret(&mut reader.take(MOST + 1), 0).ok()?;
    u64::try_from(bytes.len())
        .is_ok_and(|len| len <= MOST)
        .then_some(bytes)
}

/// The session `-psk_session` reads from the PEM file `name`, or the line
/// both commands print when it does not: `Can't open PSK session file
/// NAME` for a file that does not open, and `Can't read PSK session file
/// NAME` for one that holds no session.
pub fn psk_session(name: &[u8], now: u64) -> Result<Session, Vec<u8>> {
    let file = std::fs::File::open(crate::opts::path(name))
        .map_err(|_| [b"Can't open PSK session file ".as_slice(), name].concat())?;
    read(file)
        .and_then(|bytes| Session::from_pem(&bytes, now))
        .ok_or_else(|| [b"Can't read PSK session file ".as_slice(), name].concat())
}

/// The format version, the sequence's first field.
const FORMAT: u64 = 1;
const TLS13: u64 = 0x0304;
/// The longest session ID or session ID context (RFC 5246 §7.4.1.2).
pub const MAX_ID: usize = 32;
/// The flag of a session with the extended master secret.
const EXTENDED_MASTER_SECRET: u64 = 1;
/// The timeout OpenSSL gives a session that names none.
const DEFAULT_TIMEOUT: u64 = 3;
/// The longest master secret both oracles read in a session; one longer
/// fails as the session does not read.
const MAX_MASTER: usize = 512;

const TIME: u32 = 1;
const TIMEOUT: u32 = 2;
const PEER: u32 = 3;
const CONTEXT: u32 = 4;
const VERIFY_RESULT: u32 = 5;
const HOSTNAME: u32 = 6;
const PSK_HINT: u32 = 7;
const PSK_IDENTITY: u32 = 8;
const LIFETIME_HINT: u32 = 9;
const TICKET: u32 = 10;
const FLAGS: u32 = 13;
const AGE_ADD: u32 = 14;
const MAX_EARLY_DATA: u32 = 15;
const ALPN: u32 = 16;
const MAX_FRAGMENT_LENGTH: u32 = 17;
const GROUP: u32 = 19;

/// A session as `sess_id` holds it.
pub struct Session {
    version: u64,
    suite: u16,
    id: Vec<u8>,
    master: Zeroizing<Vec<u8>>,
    time: Nanos,
    timeout: Nanos,
    peer: Option<Certificate>,
    context: Vec<u8>,
    verify_result: u64,
    hostname: Option<Vec<u8>>,
    psk_hint: Option<Vec<u8>>,
    psk_identity: Option<Vec<u8>>,
    /// The ticket's lifetime hint, 0 included when the file gives one.
    lifetime_hint: Option<u64>,
    ticket: Option<Vec<u8>>,
    flags: u64,
    age_add: u64,
    max_early_data: u64,
    alpn: Option<Vec<u8>>,
    max_fragment_length: u64,
    group: u64,
}

impl Session {
    /// The session in `der`, or `None` when it is not one this reader
    /// takes. `now` is the start time of a session that names none.
    pub fn from_der(der: &[u8], now: u64) -> Option<Self> {
        let mut outer = Reader::new(der);
        let mut r = outer.read_sequence().ok()?;
        if r.read::<u64>().ok()? != FORMAT {
            return None;
        }
        let version = r.read::<u64>().ok()?;
        let suite: [u8; 2] = r.read::<OctetString>().ok()?.as_bytes().try_into().ok()?;
        let suite = u16::from_be_bytes(suite);
        hello::suite_name(suite)?;
        let id = r.read::<OctetString>().ok()?.as_bytes().to_vec();
        if id.len() > MAX_ID {
            return None;
        }
        let master = Zeroizing::new(r.read::<OctetString>().ok()?.as_bytes().to_vec());
        if master.len() > MAX_MASTER {
            return None;
        }
        let mut session = Self {
            version,
            suite,
            id,
            master,
            time: Nanos::from_seconds(now),
            timeout: Nanos::from_seconds(DEFAULT_TIMEOUT),
            peer: None,
            context: Vec::new(),
            verify_result: 0,
            hostname: None,
            psk_hint: None,
            psk_identity: None,
            lifetime_hint: None,
            ticket: None,
            flags: 0,
            age_add: 0,
            max_early_data: 0,
            alpn: None,
            max_fragment_length: 0,
            group: 0,
        };
        let mut last = 0;
        while let Some(tag) = r.peek_tag().ok()? {
            let number = tag.number();
            if tag.class() != Class::ContextSpecific || !tag.is_constructed() || number <= last {
                return None;
            }
            last = number;
            let mut field = r.read_explicit(number).ok()?;
            match number {
                PEER => {
                    session.peer = Some(certificate(&field.read_element().ok()?)?);
                }
                TIME | TIMEOUT | VERIFY_RESULT | LIFETIME_HINT | FLAGS | AGE_ADD
                | MAX_EARLY_DATA | MAX_FRAGMENT_LENGTH | GROUP => {
                    let value = field.read::<u64>().ok()?;
                    // The largest each takes, as both oracles read them
                    // (`uint64_c2i: too large` past them): the times
                    // signed 64-bit, the verify result signed 32-bit, the
                    // TLS 1.3 numbers and the group 32-bit.
                    let most = match number {
                        TIME | TIMEOUT => i64::MAX.unsigned_abs(),
                        VERIFY_RESULT => u64::from(i32::MAX.unsigned_abs()),
                        AGE_ADD | MAX_EARLY_DATA | MAX_FRAGMENT_LENGTH | GROUP => {
                            u64::from(u32::MAX)
                        }
                        _ => u64::MAX,
                    };
                    if value > most {
                        return None;
                    }
                    match number {
                        // Both oracles read a time or timeout of 0 as none
                        // given, and keep the others as nanoseconds in 64
                        // bits, wrapping.
                        TIME if value == 0 => {}
                        TIMEOUT if value == 0 => {}
                        TIME => session.time = Nanos::from_seconds(value),
                        TIMEOUT => session.timeout = Nanos::from_seconds(value),
                        VERIFY_RESULT => session.verify_result = value,
                        LIFETIME_HINT => session.lifetime_hint = Some(value),
                        FLAGS => session.flags = value,
                        AGE_ADD => session.age_add = value,
                        MAX_EARLY_DATA => session.max_early_data = value,
                        MAX_FRAGMENT_LENGTH => session.max_fragment_length = value,
                        _ => session.group = value,
                    }
                }
                CONTEXT | HOSTNAME | PSK_HINT | PSK_IDENTITY | TICKET | ALPN => {
                    let value = field.read::<OctetString>().ok()?.as_bytes().to_vec();
                    match number {
                        CONTEXT if value.len() > MAX_ID => return None,
                        CONTEXT => session.context = value,
                        HOSTNAME => session.hostname = Some(value),
                        PSK_HINT => session.psk_hint = Some(value),
                        PSK_IDENTITY => session.psk_identity = Some(value),
                        TICKET => session.ticket = Some(value),
                        _ => session.alpn = Some(value),
                    }
                }
                _ => return None,
            }
            field.finish().ok()?;
        }
        r.finish().ok()?;
        Some(session)
    }

    /// The session in the first `SSL SESSION PARAMETERS` block of `pem`.
    pub fn from_pem(pem: &[u8], now: u64) -> Option<Self> {
        let block = oxi_ssl::pem::decode_labeled(pem, LABEL).ok()?;
        Self::from_der(block.contents(), now)
    }

    /// The session's DER, as 4.1.1 writes it.
    pub fn to_der(&self) -> Zeroizing<Vec<u8>> {
        self.der(false)
    }

    /// The session's DER for the TLS library to resume: as
    /// [`Session::to_der`] writes it, but with a lifetime hint of 0 kept,
    /// which ends a TLS 1.3 ticket in the library as in both oracles.
    pub fn to_resumable_der(&self) -> Zeroizing<Vec<u8>> {
        self.der(true)
    }

    fn der(&self, zero_hint: bool) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.sequence(|w| {
            w.write(&FORMAT);
            w.write(&self.version);
            w.write(&OctetString::new(&self.suite.to_be_bytes()));
            w.write(&OctetString::new(&self.id));
            w.write(&OctetString::new(&self.master));
            let number = |w: &mut Writer, tag: u32, value: u64, always: bool| {
                if always || value != 0 {
                    w.explicit(tag, |w| w.write(&value));
                }
            };
            let octets = |w: &mut Writer, tag: u32, value: Option<&[u8]>| {
                if let Some(value) = value {
                    w.explicit(tag, |w| w.write(&OctetString::new(value)));
                }
            };
            // Each in whole seconds, and only when that is not 0, as 4.1.1
            // writes them.
            for (tag, value) in [(TIME, self.time), (TIMEOUT, self.timeout)] {
                if value.seconds() != 0 {
                    w.explicit(tag, |w| w.write(&value.seconds()));
                }
            }
            if let Some(peer) = &self.peer {
                w.explicit(PEER, |w| {
                    if let Ok(element) = Reader::new(peer.to_der()).read_element() {
                        w.element(element.tag(), element.contents());
                    }
                });
            }
            octets(w, CONTEXT, Some(&self.context));
            number(w, VERIFY_RESULT, self.verify_result, false);
            octets(w, HOSTNAME, self.hostname.as_deref());
            octets(w, PSK_HINT, self.psk_hint.as_deref());
            octets(w, PSK_IDENTITY, self.psk_identity.as_deref());
            match self.lifetime_hint {
                Some(0) if zero_hint => w.explicit(LIFETIME_HINT, |w| w.write(&0u64)),
                hint => number(w, LIFETIME_HINT, hint.unwrap_or(0), false),
            }
            octets(w, TICKET, self.ticket.as_deref());
            number(w, FLAGS, self.flags, false);
            number(w, AGE_ADD, self.age_add, false);
            number(w, MAX_EARLY_DATA, self.max_early_data, false);
            octets(w, ALPN, self.alpn.as_deref());
            number(w, MAX_FRAGMENT_LENGTH, self.max_fragment_length, false);
            number(w, GROUP, self.group, true);
        });
        Zeroizing::new(w.into_vec())
    }

    /// The session as PEM.
    pub fn to_pem(&self) -> Zeroizing<String> {
        oxi_ssl::pem::encode(LABEL, &self.to_der())
    }

    /// The server's certificate, when the session holds one.
    pub fn peer(&self) -> Option<&Certificate> {
        self.peer.as_ref()
    }

    /// Whether the session's timeout has passed at `now`, in seconds since
    /// the epoch, as OpenSSL's server finds a `-psk_session` session
    /// timed out.
    pub fn expired_at(&self, now: u64) -> bool {
        self.time.seconds().saturating_add(self.timeout.seconds()) < now
    }

    /// The TLS 1.3 external key `-psk_session` makes of the session under
    /// `identity`: its master secret, the resumption PSK, under its suite's
    /// hash (SSL_CTX_set_psk_use_session_callback(3)), an empty one
    /// included, as both oracles take it; `None` for a session of another
    /// version.
    pub fn external_psk(&self, identity: &[u8]) -> Option<ExternalPsk> {
        if self.version != TLS13 {
            return None;
        }
        let suite = CipherSuite::from_code(self.suite)?;
        ExternalPsk::with_suite(identity, &self.master, suite).ok()
    }

    /// The result of the check of the peer's chain the session keeps: 0, or
    /// the X.509 error number.
    pub fn verify_result(&self) -> u64 {
        self.verify_result
    }

    /// Sets the result of the check of the peer's chain, as the client's
    /// verify callback left it: 0, or the X.509 error number.
    pub fn set_verify_result(&mut self, code: u64) {
        self.verify_result = code;
    }

    /// Sets the session ID context, as `sess_id -context` does; `false`
    /// when it is longer than 32 bytes.
    pub fn set_context(&mut self, context: &[u8]) -> bool {
        if context.len() > MAX_ID {
            return false;
        }
        self.context = context.to_vec();
        true
    }

    /// The `SSL-Session:` block `sess_id -text` and `s_client` print.
    pub fn text(&self) -> Zeroizing<Vec<u8>> {
        let ticket = self.ticket.as_deref().map(|ticket| hexdump(ticket, 4));
        // Sized for every line, so the buffer that holds the master secret
        // never grows and frees a copy unwiped.
        let named = |value: &Option<Vec<u8>>| value.as_ref().map_or(0, Vec::len);
        let mut out = Zeroizing::new(Vec::with_capacity(
            1024 + 2 * (self.master.len() + self.id.len() + self.context.len())
                + named(&self.psk_identity)
                + named(&self.psk_hint)
                + ticket.as_ref().map_or(0, |dump| dump.len()),
        ));
        let mut line = |parts: &[&[u8]]| {
            for part in parts {
                out.extend_from_slice(part);
            }
            out.push(b'\n');
        };
        let tls13 = self.version == TLS13;
        line(&[b"SSL-Session:"]);
        line(&[b"    Protocol  : ", protocol(self.version).as_bytes()]);
        line(&[
            b"    Cipher    : ",
            hello::suite_name(self.suite).unwrap_or_default().as_bytes(),
        ]);
        line(&[b"    Session-ID: ", hex(&self.id).as_bytes()]);
        line(&[b"    Session-ID-ctx: ", hex(&self.context).as_bytes()]);
        let label: &[u8] = if tls13 {
            b"    Resumption PSK: "
        } else {
            b"    Master-Key: "
        };
        line(&[label, hex(&self.master).as_bytes()]);
        line(&[
            b"    PSK identity: ",
            self.psk_identity.as_deref().unwrap_or(b"None"),
        ]);
        line(&[
            b"    PSK identity hint: ",
            self.psk_hint.as_deref().unwrap_or(b"None"),
        ]);
        line(&[b"    SRP username: None"]);
        if let Some(hint) = self.lifetime_hint.filter(|&hint| hint != 0) {
            line(&[format!("    TLS session ticket lifetime hint: {hint} (seconds)").as_bytes()]);
        }
        if let Some(dump) = &ticket {
            line(&[b"    TLS session ticket:"]);
            line(&[dump.as_bytes()]);
        }
        // A time or timeout that wrapped to 0 prints no line, as both
        // oracles print none.
        if !self.time.is_zero() {
            line(&[format!("    Start Time: {}", self.time.seconds()).as_bytes()]);
        }
        if !self.timeout.is_zero() {
            line(&[format!("    Timeout   : {} (sec)", self.timeout.seconds()).as_bytes()]);
        }
        line(&[format!(
            "    Verify return code: {} ({})",
            self.verify_result,
            verify_text(self.verify_result)
        )
        .as_bytes()]);
        let ems: &[u8] = if self.flags & EXTENDED_MASTER_SECRET != 0 {
            b"yes"
        } else {
            b"no"
        };
        line(&[b"    Extended master secret: ", ems]);
        if tls13 {
            line(&[format!("    Max Early Data: {}", self.max_early_data).as_bytes()]);
        }
        out
    }

    /// The `-outform NSS` line: the session ID and master secret in NSS's
    /// key log form.
    pub fn nss(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            32 + 2 * self.id.len() + 2 * self.master.len(),
        ));
        out.extend_from_slice(b"RSA Session-ID:");
        out.extend_from_slice(hex(&self.id).as_bytes());
        out.extend_from_slice(b" Master-Key:");
        out.extend_from_slice(hex(&self.master).as_bytes());
        out.push(b'\n');
        out
    }
}

/// A client's session store that also hands out, in OpenSSL's form, each
/// session the server gives it, as it arrives: `s_client` writes them to
/// `-sess_out` and prints them in its full output. A TLS 1.2 session
/// arrives when its handshake ends, a TLS 1.3 ticket when the client reads
/// it after the handshake.
pub struct Arrivals {
    store: MemorySessionStore,
    arrived: Mutex<Vec<Zeroizing<Vec<u8>>>>,
}

impl Arrivals {
    /// A store of the 16 newest sessions.
    pub fn new() -> Self {
        Self {
            store: MemorySessionStore::new(16),
            arrived: Mutex::new(Vec::new()),
        }
    }

    /// Keeps a session read from a file for the next connection to
    /// `server_name`, without handing it out as an arrival.
    pub fn load(&self, server_name: Option<&str>, session: SavedSession) {
        match session {
            SavedSession::Tls13(ticket) => self.store.put(server_name, ticket),
            SavedSession::Tls12(session) => self.store.put_tls12(server_name, session),
        }
    }

    /// The DER of each session that arrived since the last call, oldest
    /// first.
    pub fn take_arrived(&self) -> Vec<Zeroizing<Vec<u8>>> {
        self.arrived
            .lock()
            .map(|mut arrived| std::mem::take(&mut *arrived))
            .unwrap_or_default()
    }

    fn arrive(&self, der: Result<Zeroizing<Vec<u8>>, oxi_ssl::tls::Error>) {
        if let (Ok(der), Ok(mut arrived)) = (der, self.arrived.lock()) {
            arrived.push(der);
        }
    }
}

impl Default for Arrivals {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore for Arrivals {
    fn put(&self, server_name: Option<&str>, ticket: Ticket) {
        self.arrive(ticket.to_der());
        self.store.put(server_name, ticket);
    }

    fn take(&self, server_name: Option<&str>) -> Option<Ticket> {
        self.store.take(server_name)
    }

    fn put_tls12(&self, server_name: Option<&str>, session: Tls12Session) {
        self.arrive(session.to_der());
        self.store.put_tls12(server_name, session);
    }

    fn take_tls12(&self, server_name: Option<&str>) -> Option<Tls12Session> {
        self.store.take_tls12(server_name)
    }
}

/// The certificate a `[3]` field holds: the whole of its one element.
fn certificate(element: &oxi_ssl::asn1::Element<'_>) -> Option<Certificate> {
    let mut w = Writer::new();
    w.element(element.tag(), element.contents());
    Certificate::from_der(&w.into_vec()).ok()
}

/// A protocol version's name, as `sess_id` prints it.
fn protocol(version: u64) -> &'static str {
    match version {
        0x0300 => "SSLv3",
        0x0301 => "TLSv1",
        0x0302 => "TLSv1.1",
        0x0303 => "TLSv1.2",
        0x0304 => "TLSv1.3",
        0xfeff => "DTLSv1",
        0xfefd => "DTLSv1.2",
        _ => "unknown",
    }
}

/// `bytes` in uppercase hex, in a buffer wiped on drop, as the master
/// secret is.
fn hex(bytes: &[u8]) -> Zeroizing<String> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Zeroizing::new(String::with_capacity(2 * bytes.len()));
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Every verify error the X.509 library reports, for its number's text.
const VERIFY_ERRORS: [VerifyErrorKind; 44] = [
    VerifyErrorKind::UnableToGetIssuerCert,
    VerifyErrorKind::UnableToDecodeIssuerPublicKey,
    VerifyErrorKind::CertSignatureFailure,
    VerifyErrorKind::CertNotYetValid,
    VerifyErrorKind::CertHasExpired,
    VerifyErrorKind::DepthZeroSelfSignedCert,
    VerifyErrorKind::SelfSignedCertInChain,
    VerifyErrorKind::UnableToGetIssuerCertLocally,
    VerifyErrorKind::UnableToVerifyLeafSignature,
    VerifyErrorKind::CertChainTooLong,
    VerifyErrorKind::CertRejected,
    VerifyErrorKind::InvalidCa,
    VerifyErrorKind::PathLengthExceeded,
    VerifyErrorKind::InvalidPurpose,
    VerifyErrorKind::KeyUsageNoCertSign,
    VerifyErrorKind::UnhandledCriticalExtension,
    VerifyErrorKind::InvalidExtension,
    VerifyErrorKind::InvalidPolicyExtension,
    VerifyErrorKind::NoExplicitPolicy,
    VerifyErrorKind::PermittedViolation,
    VerifyErrorKind::ExcludedViolation,
    VerifyErrorKind::SubtreeMinMax,
    VerifyErrorKind::UnsupportedConstraintType,
    VerifyErrorKind::UnsupportedConstraintSyntax,
    VerifyErrorKind::UnsupportedNameSyntax,
    VerifyErrorKind::HostnameMismatch,
    VerifyErrorKind::EmailMismatch,
    VerifyErrorKind::IpAddressMismatch,
    VerifyErrorKind::EeKeyTooSmall,
    VerifyErrorKind::CaKeyTooSmall,
    VerifyErrorKind::CaMdTooWeak,
    VerifyErrorKind::WorkLimitExceeded,
    VerifyErrorKind::UnsupportedSignatureAlgorithm,
    VerifyErrorKind::SignatureAlgorithmMismatch,
    VerifyErrorKind::SignatureAlgorithmInconsistency,
    VerifyErrorKind::UnableToGetCrl,
    VerifyErrorKind::CrlSignatureFailure,
    VerifyErrorKind::CrlNotYetValid,
    VerifyErrorKind::CrlHasExpired,
    VerifyErrorKind::CertRevoked,
    VerifyErrorKind::KeyUsageNoCrlSign,
    VerifyErrorKind::UnhandledCriticalCrlExtension,
    VerifyErrorKind::CrlPathValidationError,
    VerifyErrorKind::DifferentCrlScope,
];

/// A session's start time or timeout as both oracles keep one: in
/// nanoseconds in 64 bits, wrapping, so one past 18,446,744,073 seconds
/// reads as what is left over (`9223372036854775807` as `18446744072`,
/// `18446744074` as 0.29 seconds, printed `0` and written not at all), and
/// one that wraps to 0 exactly (2^55) as none, printed not at all either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Nanos(u64);

impl Nanos {
    const PER_SECOND: u64 = 1_000_000_000;

    fn from_seconds(seconds: u64) -> Self {
        Self(seconds.wrapping_mul(Self::PER_SECOND))
    }

    fn seconds(self) -> u64 {
        self.0 / Self::PER_SECOND
    }

    fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// The text of a verify result, as OpenSSL's verify errors name it.
pub fn verify_text(code: u64) -> &'static str {
    match code {
        0 => return "ok",
        // The stapled-status check of `-ocsp_check_leaf`, which is no
        // path validation error.
        74 => return "OCSP verification failed",
        _ => {}
    }
    VERIFY_ERRORS
        .iter()
        .find(|kind| u64::from(kind.code()) == code)
        .map_or("unknown certificate verification error", |kind| kind.text())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::Session;

    /// A TLS 1.2 PSK session by ticket that 4.1.1's `s_client -sess_out`
    /// wrote (rust/app-cases/files/sessions/4.1.1-psk12-ticket.pem).
    pub(crate) const PSK12_TICKET: &str = "-----BEGIN SSL SESSION PARAMETERS-----\nMIIBYgIBAQICAwMEAgCrBCBC/rtTNav0KUD922YIse6L8WK4jJZV6lng6BRAmbYG\nFAQwFqTnv/W3M2BOzK5sC6iKtzg468TV93o8UKrcNXlJ0Dn9MV0Q0SX2xzKOp5ty\nBxBMoQYCBGsVaAaiBAICHCCkAgQApwYEBGhpbnSoEQQPQ2xpZW50X2lkZW50aXR5\nqQQCAhwgqoHDBIHAWPVu4ghDn6TtUNYHMNRW9e+2bCNYA/r41/c7RHkUHq6KsbmC\naqR+4PjrT9einGOxEJXbvuj8UVgNppi9ImUeg/d0piGNIn5zajjzjR1uovvoZ5Ju\nxZ6lmZKzFOa5FVEGUIy7PHsymz2OBpUreDGjarPZcKHO5irso/quogp7eYW3s82h\nifI7o0dAwPrSzL2c/9JcJOGB8QVAx3cw6l7GsnrXQdTMI+iUMgP5Ghbjfy8HJPpS\nwA1oF288GBouK4wyrQMCAQGzAwIBAA==\n-----END SSL SESSION PARAMETERS-----\n";

    /// What 4.1.1's `sess_id -text -noout` prints for it.
    const PSK12_TICKET_TEXT: &str = "SSL-Session:\n    Protocol  : TLSv1.2\n    Cipher    : DHE-PSK-AES256-GCM-SHA384\n    Session-ID: 42FEBB5335ABF42940FDDB6608B1EE8BF162B88C9655EA59E0E8144099B60614\n    Session-ID-ctx: \n    Master-Key: 16A4E7BFF5B733604ECCAE6C0BA88AB73838EBC4D5F77A3C50AADC357949D039FD315D10D125F6C7328EA79B7207104C\n    PSK identity: Client_identity\n    PSK identity hint: hint\n    SRP username: None\n    TLS session ticket lifetime hint: 7200 (seconds)\n    TLS session ticket:\n    0000 - 58 f5 6e e2 08 43 9f a4-ed 50 d6 07 30 d4 56 f5   X.n..C...P..0.V.\n    0010 - ef b6 6c 23 58 03 fa f8-d7 f7 3b 44 79 14 1e ae   ..l#X.....;Dy...\n    0020 - 8a b1 b9 82 6a a4 7e e0-f8 eb 4f d7 a2 9c 63 b1   ....j.~...O...c.\n    0030 - 10 95 db be e8 fc 51 58-0d a6 98 bd 22 65 1e 83   ......QX....\"e..\n    0040 - f7 74 a6 21 8d 22 7e 73-6a 38 f3 8d 1d 6e a2 fb   .t.!.\"~sj8...n..\n    0050 - e8 67 92 6e c5 9e a5 99-92 b3 14 e6 b9 15 51 06   .g.n..........Q.\n    0060 - 50 8c bb 3c 7b 32 9b 3d-8e 06 95 2b 78 31 a3 6a   P..<{2.=...+x1.j\n    0070 - b3 d9 70 a1 ce e6 2a ec-a3 fa ae a2 0a 7b 79 85   ..p...*......{y.\n    0080 - b7 b3 cd a1 89 f2 3b a3-47 40 c0 fa d2 cc bd 9c   ......;.G@......\n    0090 - ff d2 5c 24 e1 81 f1 05-40 c7 77 30 ea 5e c6 b2   ..\\$....@.w0.^..\n    00a0 - 7a d7 41 d4 cc 23 e8 94-32 03 f9 1a 16 e3 7f 2f   z.A..#..2....../\n    00b0 - 07 24 fa 52 c0 0d 68 17-6f 3c 18 1a 2e 2b 8c 32   .$.R..h.o<...+.2\n\n    Start Time: 1796564998\n    Timeout   : 7200 (sec)\n    Verify return code: 0 (ok)\n    Extended master secret: yes\n";

    #[test]
    fn a_session_the_oracle_wrote_prints_and_writes_as_the_oracle_does() {
        let session = Session::from_pem(PSK12_TICKET.as_bytes(), 0).expect("reads");
        assert_eq!(String::from_utf8_lossy(&session.text()), PSK12_TICKET_TEXT);
        assert_eq!(session.to_pem().as_str(), PSK12_TICKET);
        assert_eq!(
            String::from_utf8_lossy(&session.nss()),
            "RSA Session-ID:42FEBB5335ABF42940FDDB6608B1EE8BF162B88C9655EA59E0E8144099B60614 Master-Key:16A4E7BFF5B733604ECCAE6C0BA88AB73838EBC4D5F77A3C50AADC357949D039FD315D10D125F6C7328EA79B7207104C\n"
        );
        assert!(session.peer().is_none());
    }

    #[test]
    fn the_context_is_set_up_to_32_bytes() {
        let mut session = Session::from_pem(PSK12_TICKET.as_bytes(), 0).expect("reads");
        assert!(!session.set_context(&[b'x'; 33]));
        assert!(session.set_context(b"abc"));
        assert_eq!(
            session.to_pem().as_str(),
            "-----BEGIN SSL SESSION PARAMETERS-----\nMIIBZQIBAQICAwMEAgCrBCBC/rtTNav0KUD922YIse6L8WK4jJZV6lng6BRAmbYG\nFAQwFqTnv/W3M2BOzK5sC6iKtzg468TV93o8UKrcNXlJ0Dn9MV0Q0SX2xzKOp5ty\nBxBMoQYCBGsVaAaiBAICHCCkBQQDYWJjpwYEBGhpbnSoEQQPQ2xpZW50X2lkZW50\naXR5qQQCAhwgqoHDBIHAWPVu4ghDn6TtUNYHMNRW9e+2bCNYA/r41/c7RHkUHq6K\nsbmCaqR+4PjrT9einGOxEJXbvuj8UVgNppi9ImUeg/d0piGNIn5zajjzjR1uovvo\nZ5JuxZ6lmZKzFOa5FVEGUIy7PHsymz2OBpUreDGjarPZcKHO5irso/quogp7eYW3\ns82hifI7o0dAwPrSzL2c/9JcJOGB8QVAx3cw6l7GsnrXQdTMI+iUMgP5Ghbjfy8H\nJPpSwA1oF288GBouK4wyrQMCAQGzAwIBAA==\n-----END SSL SESSION PARAMETERS-----\n"
        );
    }

    #[test]
    fn sessions_it_does_not_take_are_refused() {
        let der = Session::from_pem(PSK12_TICKET.as_bytes(), 0)
            .expect("reads")
            .to_der();
        assert!(Session::from_der(&der, 0).is_some());
        // Another format version, an unknown suite, and a tag OpenSSL's
        // clients never write (18).
        let mut format = der.to_vec();
        format[6] = 2;
        let mut suite = der.to_vec();
        suite[13] = 0x16;
        for bad in [format, suite] {
            assert!(Session::from_der(&bad, 0).is_none());
        }
        // Bytes after the session are passed over, as 4.1.1 does.
        let mut trailing = der.to_vec();
        trailing.push(0);
        assert_eq!(
            Session::from_der(&trailing, 0).map(|session| session.to_der()),
            Some(der.clone())
        );
        let mut tag = der.to_vec();
        let at = tag.len() - 5;
        tag[at] = 0xb2;
        assert!(Session::from_der(&tag, 0).is_none());
    }

    #[test]
    fn the_fragment_length_4_1_1_s_client_saves_is_kept() {
        // The session with [17] { 1 }, 512 bytes, before its group [19],
        // as 4.1.1's client saves it after `-maxfraglen 512`.
        let der = Session::from_pem(PSK12_TICKET.as_bytes(), 0)
            .expect("reads")
            .to_der();
        assert_eq!(der[..2], [0x30, 0x82]);
        let (body, group) = der[4..].split_at(der.len() - 4 - 5);
        let mut with = vec![0x30, 0x82];
        with.extend(u16::try_from(body.len() + 10).expect("short").to_be_bytes());
        with.extend(body);
        with.extend([0xb1, 0x03, 0x02, 0x01, 0x01]);
        with.extend(group);
        let session = Session::from_der(&with, 0).expect("reads");
        assert_eq!(*session.to_der(), with);
        assert_eq!(String::from_utf8_lossy(&session.text()), PSK12_TICKET_TEXT);
    }

    #[test]
    fn a_field_given_twice_is_refused() {
        // SEQUENCE { 1, 0x0303, C02C, '', '', [1] { 5 } }, then [1] twice.
        let head = [
            0x02, 0x01, 0x01, 0x02, 0x02, 0x03, 0x03, 0x04, 0x02, 0xc0, 0x2c, 0x04, 0x00, 0x04,
            0x00,
        ];
        let time = [0xa1, 0x03, 0x02, 0x01, 0x05];
        let sequence = |fields: &[&[u8]]| {
            let body: Vec<u8> = fields.concat();
            let mut der = vec![0x30, u8::try_from(body.len()).expect("short")];
            der.extend(body);
            der
        };
        assert!(Session::from_der(&sequence(&[&head, &time]), 0).is_some());
        assert!(Session::from_der(&sequence(&[&head, &time, &time]), 0).is_none());
    }

    /// A TLS 1.3 session of TLS_AES_256_GCM_SHA384 with `master`, and
    /// `field` of tag `tag`, as `Session::to_der` writes it.
    fn tls13(master: &[u8], tag: u32, field: u64) -> Vec<u8> {
        let mut w = oxi_ssl::asn1::Writer::new();
        w.sequence(|w| {
            w.write(&super::FORMAT);
            w.write(&super::TLS13);
            w.write(&oxi_ssl::asn1::OctetString::new(&[0x13, 0x02]));
            w.write(&oxi_ssl::asn1::OctetString::new(&[]));
            w.write(&oxi_ssl::asn1::OctetString::new(master));
            w.explicit(tag, |w| w.write(&field));
        });
        w.into_vec()
    }

    #[test]
    fn masters_and_numbers_past_what_the_oracles_read_are_refused() {
        // A master secret of up to 512 bytes, an empty one included, as
        // both oracles' `sess_id` and `-psk_session` read them.
        for (len, taken) in [(0, true), (512, true), (513, false), (65_536, false)] {
            let der = tls13(&vec![7; len], super::TIME, 1);
            let session = Session::from_der(&der, 0);
            assert_eq!(session.is_some(), taken, "{len}");
            if let Some(session) = session {
                assert!(session.external_psk(b"id").is_some(), "{len}");
            }
        }
        // Each number to its largest, and one past.
        let signed64 = i64::MAX.unsigned_abs();
        let signed32 = u64::from(i32::MAX.unsigned_abs());
        let unsigned32 = u64::from(u32::MAX);
        for (tag, most) in [
            (super::TIME, signed64),
            (super::TIMEOUT, signed64),
            (super::VERIFY_RESULT, signed32),
            (super::AGE_ADD, unsigned32),
            (super::MAX_EARLY_DATA, unsigned32),
            (super::MAX_FRAGMENT_LENGTH, unsigned32),
            (super::GROUP, unsigned32),
        ] {
            assert!(Session::from_der(&tls13(&[7; 48], tag, most), 0).is_some());
            assert!(Session::from_der(&tls13(&[7; 48], tag, most + 1), 0).is_none());
        }
        for tag in [super::LIFETIME_HINT, super::FLAGS] {
            assert!(Session::from_der(&tls13(&[7; 48], tag, u64::MAX), 0).is_some());
        }
    }

    #[test]
    fn files_past_the_most_are_not_read() {
        let mut file = PSK12_TICKET.as_bytes().to_vec();
        assert!(super::read(file.as_slice()).is_some());
        file.resize(usize::try_from(super::MOST).expect("fits") + 1, b'\n');
        assert!(super::read(file.as_slice()).is_none());
        file.pop();
        assert!(super::read(file.as_slice()).is_some());
    }

    #[test]
    fn missing_times_take_the_defaults() {
        // SEQUENCE { 1, 0x0303, C02C, '', '' }
        let der = [
            0x30, 0x0f, 0x02, 0x01, 0x01, 0x02, 0x02, 0x03, 0x03, 0x04, 0x02, 0xc0, 0x2c, 0x04,
            0x00, 0x04, 0x00,
        ];
        let text = Session::from_der(&der, 1234).expect("reads").text();
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.contains("    Start Time: 1234\n    Timeout   : 3 (sec)\n"),
            "{text}"
        );
    }

    #[test]
    fn times_read_print_and_write_as_both_oracles_keep_them() {
        // What 4.1.1's and 3.5.10's `sess_id -text` print and `-outform
        // DER` writes of each time and timeout: 0 is none given, now and 3
        // seconds; the others wrap as nanoseconds in 64 bits; one that wraps
        // to 0 exactly prints and writes nothing.
        let seconds_of = |tag: u32, value: u64| {
            let session = Session::from_der(&tls13(&[7; 48], tag, value), 1234).expect("reads");
            let text = String::from_utf8_lossy(&session.text()).into_owned();
            let label = if tag == super::TIME {
                "    Start Time: "
            } else {
                "    Timeout   : "
            };
            let printed = text
                .lines()
                .find_map(|line| line.strip_prefix(label))
                .map(|rest| rest.trim_end_matches(" (sec)").to_string());
            let again = Session::from_der(&session.to_der(), 99).expect("reads again");
            let written = String::from_utf8_lossy(&again.text())
                .lines()
                .find_map(|line| line.strip_prefix(label))
                .map(|rest| rest.trim_end_matches(" (sec)").to_string());
            (printed, written)
        };
        let some = |text: &str| Some(text.to_string());
        for (tag, value, printed) in [
            (super::TIME, 0, some("1234")),
            (super::TIME, 1, some("1")),
            (super::TIME, 18_446_744_073, some("18446744073")),
            (super::TIME, 18_446_744_074, some("0")),
            (super::TIME, 18_446_744_080, some("6")),
            (super::TIME, 20_000_000_000, some("1553255926")),
            (super::TIME, i64::MAX.unsigned_abs(), some("18446744072")),
            (super::TIME, 1 << 55, None),
            (super::TIMEOUT, 0, some("3")),
            (super::TIMEOUT, 18_446_744_080, some("6")),
            (super::TIMEOUT, i64::MAX.unsigned_abs(), some("18446744072")),
            (super::TIMEOUT, 1 << 55, None),
        ] {
            let (shown, kept) = seconds_of(tag, value);
            // Written in whole seconds, and not at all when that is 0.
            let der = Session::from_der(&tls13(&[7; 48], tag, value), 1234)
                .expect("reads")
                .to_der();
            let mut outer = oxi_ssl::asn1::Reader::new(&der);
            let mut fields = outer.read_sequence().expect("a session");
            let mut written = false;
            while !fields.is_empty() {
                let element = fields.read_element().expect("a field");
                let field_tag = element.tag();
                written |=
                    field_tag.class() == super::Class::ContextSpecific && field_tag.number() == tag;
            }
            let whole_seconds = !matches!(printed.as_deref(), Some("0") | None);
            assert_eq!(written, whole_seconds, "{tag} {value} in the DER");
            assert_eq!(shown, printed, "{tag} {value}");
            // Written back as printed, but one written as 0 or not at all
            // reads again as none given: now, here 99, or 3 seconds.
            let expected = match printed.as_deref() {
                Some("0") | None if tag == super::TIME => some("99"),
                None => some("3"),
                _ => printed,
            };
            assert_eq!(kept, expected, "{tag} {value} written");
        }
    }
}
