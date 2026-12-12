//! Session resumption (RFC 9846 §2.2, §4.7.1) and 0-RTT anti-replay (§8).
//!
//! A server's tickets are stateless by default: each one seals the
//! ticket's PSK and the session's parameters with AES-256-GCM under a
//! [`TicketKey`] the server holds, and the server keeps no record of the
//! tickets it issued. A server of stateful tickets keeps each ticket's
//! session in its session cache instead, under a random 32-byte ID that is
//! all the ticket holds, as OpenSSL's are under `SSL_OP_NO_TICKET`
//! (SSL_CTX_set_options(3)).
//! A client keeps each ticket it receives as a [`Ticket`] in a
//! [`SessionStore`] the caller can see, and takes one out to resume.
//!
//! A server that takes 0-RTT data resumes each ticket once (§8.1), so that
//! no ClientHello's 0-RTT data is taken twice: a stateful ticket's session
//! leaves the cache as it is found, and the server asks an [`AntiReplay`]
//! whether it has seen a sealed ticket before. [`StrikeRegister`] records
//! each sealed ticket until it expires, holds at most a fixed number of
//! them, and fails closed when it is full.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{Aead, Aes256Gcm, Tag};
use oxi_ssl_x509::Certificate;
use subtle::Choice;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};
use crate::tls12::prf::{MASTER_SECRET_LEN, MasterSecret};
use crate::{CipherSuite, Error, NamedGroup, ResumptionPsk, Tls12CipherSuite, UnixTime};

/// The longest a ticket may be used, from its issue (§4.7.1): seven days.
pub(crate) const MAX_TICKET_LIFETIME: u32 = 604_800;

/// How far, in seconds, the age a client reports for a ticket may stray
/// from the age the server measures before the server refuses its 0-RTT
/// data (§8.3): "on the order of ten seconds".
pub(crate) const TICKET_AGE_TOLERANCE: u64 = 10;

const NAME_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// The ticket's kind and its suite's code point, which travel in the clear
/// after the nonce and are authenticated with the key's name: the version
/// and suite of the session are no secret, as the resumed ServerHello names
/// them in the clear too.
const HEADER_LEN: usize = 3;
/// What a sealed ticket adds to its plaintext: the key's name, the nonce,
/// the header, and the tag.
const SEAL_OVERHEAD: usize = NAME_LEN + NONCE_LEN + HEADER_LEN + TAG_LEN;

/// The kind of a TLS 1.3 ticket, the version of its plaintext layout.
const TLS13_TICKET: u8 = 1;
/// The kind of a TLS 1.2 ticket (RFC 5077).
const TLS12_TICKET: u8 = 2;

/// A key that seals and opens a server's session tickets: an AES-256-GCM
/// key and a 16-byte name that each ticket carries in the clear, so the
/// server finds the key that sealed it.
///
/// The expanded key lives in heap allocations of its own and is wiped
/// when the key is dropped. A server rotates its key with
/// [`ServerConfig::rotate_ticket_key`](crate::ServerConfig::rotate_ticket_key).
pub struct TicketKey {
    name: [u8; NAME_LEN],
    aead: Aes256Gcm,
}

impl TicketKey {
    /// A key with name `name` and AES-256-GCM key `key`. The caller wipes
    /// its copy of `key`.
    pub fn new(name: [u8; NAME_LEN], key: &[u8; 32]) -> Self {
        Self {
            name,
            aead: Aes256Gcm::new(key),
        }
    }

    /// A key and name drawn from `rng`.
    ///
    /// The draw lands in a buffer wiped on return, and whether the
    /// generator worked is known before any secret is read; the name and
    /// the key are then taken from it by `TicketKey::from_drawn`.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails.
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut drawn = Zeroizing::new([0u8; NAME_LEN + 32]);
        rng.fill_bytes(&mut *drawn).map_err(|_| Error::Random)?;
        Ok(Self::from_drawn(&drawn))
    }

    /// The name, then the key, from `drawn`, and the key expanded. It is not
    /// inlined, so `scripts/ct-check.sh` scans it as a root with `drawn`
    /// named (`scripts/ct-scans/tls-key-schedule.scan`).
    #[inline(never)]
    fn from_drawn(drawn: &[u8; NAME_LEN + 32]) -> Self {
        let (name, key) = drawn.split_at(NAME_LEN);
        let mut owned_name = [0u8; NAME_LEN];
        owned_name.copy_from_slice(name);
        let mut owned_key = Zeroizing::new([0u8; 32]);
        owned_key.copy_from_slice(key);
        Self::new(owned_name, &owned_key)
    }

    /// The key's name.
    pub fn name(&self) -> &[u8; NAME_LEN] {
        &self.name
    }
}

impl fmt::Debug for TicketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketKey")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A server's ticket keys: the one new tickets are sealed under, and the
/// one it replaced, which still opens the tickets sealed before the last
/// rotation.
#[derive(Clone, Debug)]
pub(crate) struct TicketKeys {
    current: Arc<TicketKey>,
    previous: Option<Arc<TicketKey>>,
}

impl TicketKeys {
    pub(crate) fn new(key: TicketKey) -> Self {
        Self {
            current: Arc::new(key),
            previous: None,
        }
    }

    /// Seals with `key` from now on; the current key only opens.
    pub(crate) fn rotate(&self, key: TicketKey) -> Self {
        Self {
            current: Arc::new(key),
            previous: Some(Arc::clone(&self.current)),
        }
    }

    /// The key named `name`.
    fn find(&self, name: &[u8]) -> Option<&TicketKey> {
        for key in core::iter::once(&self.current).chain(&self.previous) {
            if key.name[..] == *name {
                return Some(key);
            }
        }
        None
    }

    /// A ticket: the current key's name, a nonce from `rng`, `header` in
    /// the clear, and the plaintext `write_body` writes, `body_len` bytes,
    /// sealed with AES-256-GCM, the name and header as additional data.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails, and [`Error::InvalidConfig`]
    /// when the ticket would be over 65,535 bytes, which only a long
    /// client certificate chain makes happen; the server then sends no
    /// ticket.
    pub(crate) fn seal(
        &self,
        header: [u8; HEADER_LEN],
        body_len: usize,
        rng: &mut dyn Rng,
        write_body: impl FnOnce(&mut [u8]),
    ) -> Result<Vec<u8>, Error> {
        let total = SEAL_OVERHEAD + body_len;
        if total > 0xffff {
            return Err(Error::InvalidConfig);
        }
        let key = &self.current;
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce).map_err(|_| Error::Random)?;
        // The capacity is exactly what is written, so no secret byte is
        // left behind in a freed allocation.
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&key.name);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&header);
        out.resize(total - TAG_LEN, 0);
        let (head, plaintext) = out.split_at_mut(NAME_LEN + NONCE_LEN + HEADER_LEN);
        write_body(plaintext);
        let aad = additional_data(head);
        let Ok(tag) = key.aead.seal_in_place_detached(&nonce, &aad, plaintext) else {
            crate::deframer::wipe(&mut out);
            return Err(Error::InvalidConfig);
        };
        out.extend_from_slice(tag.as_bytes());
        Ok(out)
    }

    /// Opens a ticket sealed under one of these keys whose header is of
    /// `kind`, and gives `read` the suite code point of its header and its
    /// plaintext; `None` for a ticket of another kind, one no key of the
    /// server sealed, or one that fails its tag. A ticket the server cannot
    /// open is passed over (§4.3.11).
    ///
    /// The plaintext is read only in `read`, each `decode` below, which the
    /// constant-time scan roots with the plaintext named
    /// (`scripts/ct-scans/tls-ticket.scan`); the callers never hold it.
    fn open_ticket<T>(
        &self,
        kind: u8,
        ticket: &[u8],
        read: impl FnOnce(u16, &[u8]) -> Option<T>,
    ) -> Option<T> {
        if ticket.len() < SEAL_OVERHEAD {
            return None;
        }
        let (name, rest) = ticket.split_at(NAME_LEN);
        let (nonce, rest) = rest.split_at(NONCE_LEN);
        let (header, rest) = rest.split_at(HEADER_LEN);
        if header[0] != kind {
            return None;
        }
        let code = u16::from_be_bytes([header[1], header[2]]);
        let key = self.find(name)?;
        let (sealed, tag) = rest.split_at(rest.len() - TAG_LEN);
        let tag = Tag::from(<[u8; TAG_LEN]>::try_from(tag).ok()?);
        let mut aad = [0u8; NAME_LEN + NONCE_LEN + HEADER_LEN];
        aad[..NAME_LEN].copy_from_slice(name);
        aad[NAME_LEN + NONCE_LEN..].copy_from_slice(header);
        let aad = additional_data(&aad);
        let mut body = Zeroizing::new(alloc::vec![0u8; sealed.len()]);
        body.copy_from_slice(sealed);
        #[cfg(test)]
        opened::count(sealed.len());
        if !bool::from(open_sealed(&key.aead, nonce, &aad, &mut body, &tag)) {
            return None;
        }
        read(code, &body)
    }
}

/// How many tickets this thread has tried to open under a key of its
/// server, and how many bytes the tag checks covered: the work a hostile
/// ClientHello costs, counted rather than timed (`tests/cost.rs`).
#[cfg(test)]
pub(crate) mod opened {
    use core::cell::Cell;

    std::thread_local! {
        static WORK: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    pub(crate) fn count(bytes: usize) {
        WORK.with(|work| {
            let (tickets, total) = work.get();
            work.set((tickets + 1, total + bytes));
        });
    }

    /// The tickets tried and the bytes opened since the last call.
    pub(crate) fn take() -> (usize, usize) {
        WORK.with(|work| work.replace((0, 0)))
    }
}

/// The additional data of a ticket whose first bytes are `head`: the key's
/// name and the header, without the nonce between them.
fn additional_data(head: &[u8]) -> [u8; NAME_LEN + HEADER_LEN] {
    let mut aad = [0u8; NAME_LEN + HEADER_LEN];
    aad[..NAME_LEN].copy_from_slice(&head[..NAME_LEN]);
    aad[NAME_LEN..].copy_from_slice(&head[NAME_LEN + NONCE_LEN..NAME_LEN + NONCE_LEN + HEADER_LEN]);
    aad
}

/// What a server's ticket holds, sealed or in its session cache: the
/// ticket's PSK and what the session that issued it agreed.
pub(crate) struct SessionState {
    pub(crate) suite: CipherSuite,
    pub(crate) psk: ResumptionPsk,
    /// When the server issued the ticket, by its own clock.
    pub(crate) issued: UnixTime,
    pub(crate) lifetime: u32,
    pub(crate) age_add: u32,
    /// The most 0-RTT bytes the ticket allows; 0 for none.
    pub(crate) max_early_data: u32,
    /// The group of the full handshake the session goes back to, which
    /// sets the groups a resumption may use.
    pub(crate) group: Option<NamedGroup>,
    pub(crate) alpn: Option<Vec<u8>>,
    /// The client's certificate chain, if it authenticated.
    pub(crate) client_chain: Arc<[Certificate]>,
}

/// The fixed fields after the PSK: when the ticket was issued, its
/// lifetime, its `ticket_age_add`, and its 0-RTT allowance.
const FIXED_LEN: usize = 8 + 4 + 4 + 4;

impl SessionState {
    /// A copy, with the PSK in a new home of its own.
    #[cfg(feature = "std")]
    fn duplicate(&self) -> Self {
        Self {
            suite: self.suite,
            psk: self.psk.duplicate(),
            issued: self.issued,
            lifetime: self.lifetime,
            age_add: self.age_add,
            max_early_data: self.max_early_data,
            group: self.group,
            alpn: self.alpn.clone(),
            client_chain: self.client_chain.clone(),
        }
    }

    /// Whether the ticket may still be used at `now`, allowing for a clock
    /// that runs behind the one that issued it by up to
    /// [`TICKET_AGE_TOLERANCE`].
    pub(crate) fn is_valid_at(&self, now: UnixTime) -> bool {
        valid_at(self.issued, self.lifetime, now)
    }

    /// The ticket: this state sealed under `keys`' current key. Its
    /// plaintext is the PSK, the fixed fields, and the session's public
    /// parameters, which [`SessionState::public_parameters`] encodes
    /// before any secret is touched.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails, and [`Error::InvalidConfig`]
    /// when the ticket would be over 65,535 bytes, which only a long
    /// client certificate chain makes happen; the server then sends no
    /// ticket.
    pub(crate) fn seal(&self, keys: &TicketKeys, rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
        let parameters = self.public_parameters()?;
        let [high, low] = self.suite.code().to_be_bytes();
        let body_len = self.psk.as_bytes().len() + FIXED_LEN + parameters.len();
        keys.seal([TLS13_TICKET, high, low], body_len, rng, |out| {
            self.write_body(&parameters, out);
        })
    }

    /// The group, the ALPN protocol, and the client's chain, as the ticket
    /// carries them.
    fn public_parameters(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        w.u16(self.group.map_or(0, NamedGroup::code));
        w.vec8(|w| w.bytes(self.alpn.as_deref().unwrap_or_default()));
        w.vec24(|w| {
            for certificate in self.client_chain.iter() {
                w.vec24(|w| w.bytes(certificate.to_der()));
            }
        });
        w.finish().map_err(|_| Error::InvalidConfig)
    }

    /// Writes the ticket's plaintext into `out`, which is exactly its
    /// length: the PSK, the fixed fields, and `parameters`. This is where
    /// the PSK enters the ticket, so it is not inlined, and
    /// `scripts/ct-check.sh` scans it as a root
    /// (`scripts/ct-scans/tls-key-schedule.scan`).
    #[inline(never)]
    fn write_body(&self, parameters: &[u8], out: &mut [u8]) {
        let psk = self.psk.as_bytes();
        if out.len() != psk.len() + FIXED_LEN + parameters.len() {
            return;
        }
        let (secret, rest) = out.split_at_mut(psk.len());
        secret.copy_from_slice(psk);
        let (fixed, rest) = rest.split_at_mut(FIXED_LEN);
        fixed[..8].copy_from_slice(&self.issued.0.to_be_bytes());
        fixed[8..12].copy_from_slice(&self.lifetime.to_be_bytes());
        fixed[12..16].copy_from_slice(&self.age_add.to_be_bytes());
        fixed[16..].copy_from_slice(&self.max_early_data.to_be_bytes());
        rest.copy_from_slice(parameters);
    }

    /// Opens a TLS 1.3 ticket sealed under one of `keys`, or `None` for a
    /// ticket of another kind, one no key of the server sealed, or one that
    /// fails its tag: a ticket the server cannot open is passed over
    /// (§4.3.11).
    pub(crate) fn open(keys: &TicketKeys, ticket: &[u8]) -> Option<Self> {
        keys.open_ticket(TLS13_TICKET, ticket, Self::decode)
    }

    /// The state in an opened ticket's plaintext `body`, for the suite of
    /// code point `code`: the PSK, whose length the suite gives, at the
    /// front, the fixed fields after it, and the public parameters, which
    /// [`SessionState::assemble`] reads. Only lengths that the suite and
    /// `body.len()` give decide anything here, so it is not inlined, and
    /// `scripts/ct-check.sh` scans it as a root with `body` named
    /// (`scripts/ct-scans/tls-ticket.scan`). The plaintext goes from
    /// [`TicketKeys::open_ticket`] straight here, and nothing else reads it.
    #[inline(never)]
    fn decode(code: u16, body: &[u8]) -> Option<Self> {
        let suite = CipherSuite::from_code(code)?;
        let psk_len = suite.hash_len();
        if body.len() < psk_len + FIXED_LEN {
            return None;
        }
        let (psk, rest) = body.split_at(psk_len);
        let psk = ResumptionPsk::from_bytes(suite, psk).ok()?;
        let (fixed, parameters) = rest.split_at(FIXED_LEN);
        let (issued, fixed) = fixed.split_at(8);
        let (lifetime, fixed) = fixed.split_at(4);
        let (age_add, max_early_data) = fixed.split_at(4);
        let fixed = Fixed {
            issued: UnixTime(u64::from_be_bytes(issued.try_into().ok()?)),
            lifetime: u32::from_be_bytes(lifetime.try_into().ok()?),
            age_add: u32::from_be_bytes(age_add.try_into().ok()?),
            max_early_data: u32::from_be_bytes(max_early_data.try_into().ok()?),
        };
        Self::assemble(suite, psk, fixed, parameters)
    }

    /// The state from its PSK, its fixed fields, and its encoded public
    /// parameters, which this reads: the group, the ALPN protocol, and the
    /// client's chain. They are what the session agreed in the open, so
    /// the scan names this function public; the PSK only moves through it
    /// (`scripts/ct-scans/tls-ticket.scan`).
    #[inline(never)]
    fn assemble(
        suite: CipherSuite,
        psk: ResumptionPsk,
        fixed: Fixed,
        parameters: &[u8],
    ) -> Option<Self> {
        let mut reader = Reader::new(parameters);
        let group = match reader.u16().ok()? {
            0 => None,
            code => Some(NamedGroup::from_code(code)?),
        };
        let alpn = reader.vec8(0, 0xff).ok()?;
        let mut chain = Reader::new(reader.vec24(0, 0xff_ffff).ok()?);
        reader.finish().ok()?;
        let mut client_chain = Vec::new();
        while !chain.is_empty() {
            client_chain.push(Certificate::from_der(chain.vec24(1, 0xff_ffff).ok()?).ok()?);
        }
        let alpn = if alpn.is_empty() {
            None
        } else {
            Some(alpn.to_vec())
        };
        Some(Self {
            suite,
            psk,
            issued: fixed.issued,
            lifetime: fixed.lifetime,
            age_add: fixed.age_add,
            max_early_data: fixed.max_early_data,
            group,
            alpn,
            client_chain: client_chain.into(),
        })
    }
}

/// The fixed fields of a TLS 1.3 ticket's plaintext.
struct Fixed {
    issued: UnixTime,
    lifetime: u32,
    age_add: u32,
    max_early_data: u32,
}

/// What a TLS 1.2 session keeps to be resumed (RFC 5246 §7.3): the master
/// secret and what the full handshake agreed. A server seals it in a
/// ticket (RFC 5077 §4) or keeps it under a session ID; a client keeps it
/// in a [`Tls12Session`]. Only a session with the extended master secret
/// is ever made (RFC 7627 §5.3), so none here lacks it.
pub(crate) struct Session12 {
    pub(crate) suite: Tls12CipherSuite,
    pub(crate) master: MasterSecret,
    /// When the session was made, by the clock of the side keeping it.
    pub(crate) issued: UnixTime,
    /// How long it may be resumed, in seconds.
    pub(crate) lifetime: u32,
    /// The name the client sent in `server_name`, which a resumption must
    /// send again (RFC 6066 §3).
    pub(crate) server_name: Option<String>,
    /// The PSK identity of a pre-shared-key suite's session.
    pub(crate) psk_identity: Option<Vec<u8>>,
    /// The peer's certificate chain: the client's on a server, if it sent
    /// one; the server's on a client.
    pub(crate) peer_chain: Arc<[Certificate]>,
}

/// The fixed fields after a TLS 1.2 ticket's master secret: when it was
/// issued and its lifetime.
const FIXED12_LEN: usize = 8 + 4;

impl Session12 {
    /// A copy, with the master secret in a new home of its own.
    #[cfg(feature = "std")]
    pub(crate) fn duplicate(&self) -> Self {
        Self {
            suite: self.suite,
            master: self.master.duplicate(),
            issued: self.issued,
            lifetime: self.lifetime,
            server_name: self.server_name.clone(),
            psk_identity: self.psk_identity.clone(),
            peer_chain: self.peer_chain.clone(),
        }
    }

    /// Whether the session may still be resumed at `now`, allowing for a
    /// clock that runs behind the one that made it by up to
    /// [`TICKET_AGE_TOLERANCE`].
    pub(crate) fn is_valid_at(&self, now: UnixTime) -> bool {
        valid_at(self.issued, self.lifetime, now)
    }

    /// The ticket (RFC 5077 §4): this session sealed under `keys`' current
    /// key, its plaintext the master secret, the fixed fields, and the
    /// session's public parameters.
    ///
    /// # Errors
    ///
    /// As for [`SessionState::seal`].
    pub(crate) fn seal(&self, keys: &TicketKeys, rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
        let parameters = self.public_parameters()?;
        let [high, low] = self.suite.code().to_be_bytes();
        let body_len = MASTER_SECRET_LEN + FIXED12_LEN + parameters.len();
        keys.seal([TLS12_TICKET, high, low], body_len, rng, |out| {
            self.write_body(&parameters, out);
        })
    }

    /// The server name, the PSK identity, and the peer's chain, as the
    /// ticket carries them.
    fn public_parameters(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        w.vec16(|w| w.bytes(self.server_name.as_deref().unwrap_or_default().as_bytes()));
        match &self.psk_identity {
            Some(identity) => {
                w.u8(1);
                w.vec16(|w| w.bytes(identity));
            }
            None => w.u8(0),
        }
        w.vec24(|w| {
            for certificate in self.peer_chain.iter() {
                w.vec24(|w| w.bytes(certificate.to_der()));
            }
        });
        w.finish().map_err(|_| Error::InvalidConfig)
    }

    /// Writes the ticket's plaintext into `out`, which is exactly its
    /// length: the master secret, the fixed fields, and `parameters`. This
    /// is where the master secret enters the ticket, so it is not inlined,
    /// and `scripts/ct-check.sh` scans it as a root
    /// (`scripts/ct-scans/tls-key-schedule.scan`).
    #[inline(never)]
    fn write_body(&self, parameters: &[u8], out: &mut [u8]) {
        let master = self.master.as_bytes();
        if out.len() != master.len() + FIXED12_LEN + parameters.len() {
            return;
        }
        let (secret, rest) = out.split_at_mut(master.len());
        secret.copy_from_slice(master);
        let (fixed, rest) = rest.split_at_mut(FIXED12_LEN);
        fixed[..8].copy_from_slice(&self.issued.0.to_be_bytes());
        fixed[8..].copy_from_slice(&self.lifetime.to_be_bytes());
        rest.copy_from_slice(parameters);
    }

    /// Opens a TLS 1.2 ticket sealed under one of `keys`, or `None` for a
    /// ticket of another kind or suite, one no key of the server sealed, or
    /// one that fails its tag: a server that cannot open a ticket runs a
    /// full handshake (RFC 5077 §3.4).
    pub(crate) fn open(keys: &TicketKeys, ticket: &[u8]) -> Option<Self> {
        keys.open_ticket(TLS12_TICKET, ticket, Self::decode)
    }

    /// The session in an opened ticket's plaintext `body`, for the suite of
    /// code point `code`: the master secret at the front, the fixed fields
    /// after it, and the public parameters, which [`Session12::assemble`]
    /// reads. Only the length of `body` decides anything here, so it is not
    /// inlined, and `scripts/ct-check.sh` scans it as a root with `body`
    /// named (`scripts/ct-scans/tls-ticket.scan`). The plaintext goes from
    /// [`TicketKeys::open_ticket`] straight here, and nothing else reads it.
    #[inline(never)]
    fn decode(code: u16, body: &[u8]) -> Option<Self> {
        let suite = Tls12CipherSuite::from_code(code)?;
        if body.len() < MASTER_SECRET_LEN + FIXED12_LEN {
            return None;
        }
        let (master, rest) = body.split_at(MASTER_SECRET_LEN);
        let master = MasterSecret::from_slice(suite, master)?;
        let (fixed, parameters) = rest.split_at(FIXED12_LEN);
        let (issued, lifetime) = fixed.split_at(8);
        let issued = UnixTime(u64::from_be_bytes(issued.try_into().ok()?));
        let lifetime = u32::from_be_bytes(lifetime.try_into().ok()?);
        Self::assemble(suite, master, issued, lifetime, parameters)
    }

    /// The session from its master secret, its fixed fields, and its
    /// encoded public parameters, which this reads: the server name, the
    /// PSK identity, and the peer's chain. They are what the session
    /// agreed in the open, or the client sent in the clear, so the scan
    /// names this function public; the master secret only moves through it
    /// (`scripts/ct-scans/tls-ticket.scan`).
    #[inline(never)]
    fn assemble(
        suite: Tls12CipherSuite,
        master: MasterSecret,
        issued: UnixTime,
        lifetime: u32,
        parameters: &[u8],
    ) -> Option<Self> {
        let mut reader = Reader::new(parameters);
        let name = reader.vec16(0, 0xffff).ok()?;
        let psk_identity = match reader.u8().ok()? {
            0 => None,
            1 => Some(reader.vec16(0, 0xffff).ok()?.to_vec()),
            _ => return None,
        };
        let mut chain = Reader::new(reader.vec24(0, 0xff_ffff).ok()?);
        reader.finish().ok()?;
        let mut peer_chain = Vec::new();
        while !chain.is_empty() {
            peer_chain.push(Certificate::from_der(chain.vec24(1, 0xff_ffff).ok()?).ok()?);
        }
        let server_name = if name.is_empty() {
            None
        } else {
            Some(String::from(core::str::from_utf8(name).ok()?))
        };
        Some(Self {
            suite,
            master,
            issued,
            lifetime,
            server_name,
            psk_identity,
            peer_chain: peer_chain.into(),
        })
    }
}

/// Whether a session made at `issued` for `lifetime` seconds may still be
/// resumed at `now`, allowing for a clock that runs behind the one that
/// made it by up to [`TICKET_AGE_TOLERANCE`].
fn valid_at(issued: UnixTime, lifetime: u32, now: UnixTime) -> bool {
    issued.0 <= now.0.saturating_add(TICKET_AGE_TOLERANCE)
        && now.0.saturating_sub(issued.0) <= u64::from(lifetime)
}

/// A session a server keeps under an ID: a TLS 1.2 session it resumes by
/// session ID (RFC 5246 §7.4.1.2), or a TLS 1.3 one a stateful ticket
/// names. A TLS 1.2 session ID, which the ServerHello sends in the clear,
/// never opens a TLS 1.3 session, nor a ticket a TLS 1.2 one.
pub(crate) enum Cached {
    Tls12(Session12),
    Tls13(SessionState),
}

#[cfg(feature = "std")]
impl Cached {
    fn is_valid_at(&self, now: UnixTime) -> bool {
        match self {
            Self::Tls12(session) => session.is_valid_at(now),
            Self::Tls13(state) => state.is_valid_at(now),
        }
    }

    fn duplicate(&self) -> Self {
        match self {
            Self::Tls12(session) => Self::Tls12(session.duplicate()),
            Self::Tls13(state) => Self::Tls13(state.duplicate()),
        }
    }
}

/// Where a server keeps the sessions it resumes by ID: TLS 1.2 sessions
/// by session ID, and TLS 1.3 ones by stateful ticket.
pub(crate) trait SessionCache: Send + Sync {
    /// Keeps `session` under `id`.
    fn put(&self, id: [u8; SESSION_ID_LEN], session: Cached);

    /// A copy of the session under `id`, if it is kept and still valid at
    /// `now`.
    fn get(&self, id: &[u8], now: UnixTime) -> Option<Cached>;

    /// Whether a session is kept under `id`, valid or not.
    fn contains(&self, id: &[u8; SESSION_ID_LEN]) -> bool;

    /// Drops the session under `id`, if one is kept.
    fn remove(&self, id: &[u8; SESSION_ID_LEN]);

    /// How many sessions are kept, valid or not.
    fn len(&self) -> usize;

    /// How many sessions [`get`](SessionCache::get) found past their
    /// lifetime and dropped, as OpenSSL's `SSL_CTX_sess_timeouts` counts
    /// them.
    fn timeouts(&self) -> usize;

    /// How many sessions [`put`](SessionCache::put) pushed out to make
    /// room, as OpenSSL's `SSL_CTX_sess_cache_full` counts them.
    fn overflows(&self) -> usize;
}

/// Where a server's TLS 1.3 tickets come from.
pub(crate) enum TicketIssuer<'a> {
    /// Each ticket seals its session under the current ticket key.
    Sealed(&'a TicketKeys),
    /// Each ticket is the ID its session is kept under in the cache.
    Stateful(&'a dyn SessionCache),
}

/// The length of the session IDs a server makes, and of its stateful
/// tickets.
pub(crate) const SESSION_ID_LEN: usize = 32;

/// How many IDs a server draws before it gives up on one its cache does
/// not hold.
const SESSION_ID_TRIES: usize = 10;

/// A new session ID, or stateful ticket: `prefix`, at most its first 32
/// bytes, then bytes from `rng`, drawn again while `cache` holds the ID,
/// as OpenSSL's `s_server -id_prefix` makes them.
///
/// # Errors
///
/// [`Error::Random`] when `rng` fails, and [`Error::SessionIdUnavailable`]
/// when every draw is held, as for a prefix of 32 bytes once one session
/// is kept.
pub(crate) fn new_session_id(
    prefix: &[u8],
    cache: &dyn SessionCache,
    rng: &mut dyn Rng,
) -> Result<[u8; SESSION_ID_LEN], Error> {
    for _ in 0..SESSION_ID_TRIES {
        let mut id = [0u8; SESSION_ID_LEN];
        rng.fill_bytes(&mut id).map_err(|_| Error::Random)?;
        let fixed = prefix.len().min(SESSION_ID_LEN);
        id[..fixed].copy_from_slice(&prefix[..fixed]);
        if !cache.contains(&id) {
            return Ok(id);
        }
    }
    Err(Error::SessionIdUnavailable)
}

/// A [`SessionCache`] in memory of at most `capacity` sessions: a new
/// session pushes out the oldest when it is full, and a session found
/// after its lifetime is dropped; it counts both.
#[cfg(feature = "std")]
pub(crate) struct MemorySessionCache {
    capacity: usize,
    inner: std::sync::Mutex<Sessions>,
}

#[cfg(feature = "std")]
#[derive(Default)]
struct Sessions {
    by_id: std::collections::HashMap<[u8; SESSION_ID_LEN], Cached>,
    /// The IDs in the order their sessions came, oldest first.
    order: alloc::collections::VecDeque<[u8; SESSION_ID_LEN]>,
    timeouts: usize,
    overflows: usize,
}

#[cfg(feature = "std")]
impl MemorySessionCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: std::sync::Mutex::new(Sessions::default()),
        }
    }
}

#[cfg(feature = "std")]
impl SessionCache for MemorySessionCache {
    fn put(&self, id: [u8; SESSION_ID_LEN], session: Cached) {
        let Ok(mut sessions) = self.inner.lock() else {
            return;
        };
        while sessions.by_id.len() >= self.capacity {
            let Some(oldest) = sessions.order.pop_front() else {
                break;
            };
            sessions.by_id.remove(&oldest);
            sessions.overflows += 1;
        }
        if self.capacity == 0 {
            return;
        }
        if sessions.by_id.insert(id, session).is_none() {
            sessions.order.push_back(id);
        }
    }

    fn get(&self, id: &[u8], now: UnixTime) -> Option<Cached> {
        let id: [u8; SESSION_ID_LEN] = id.try_into().ok()?;
        let mut sessions = self.inner.lock().ok()?;
        let valid = sessions.by_id.get(&id)?.is_valid_at(now);
        if !valid {
            sessions.by_id.remove(&id);
            sessions.order.retain(|kept| *kept != id);
            sessions.timeouts += 1;
            return None;
        }
        sessions.by_id.get(&id).map(Cached::duplicate)
    }

    fn contains(&self, id: &[u8; SESSION_ID_LEN]) -> bool {
        self.inner
            .lock()
            .is_ok_and(|sessions| sessions.by_id.contains_key(id))
    }

    fn remove(&self, id: &[u8; SESSION_ID_LEN]) {
        if let Ok(mut sessions) = self.inner.lock()
            && sessions.by_id.remove(id).is_some()
        {
            sessions.order.retain(|kept| kept != id);
        }
    }

    fn len(&self) -> usize {
        self.inner.lock().map_or(0, |sessions| sessions.by_id.len())
    }

    fn timeouts(&self) -> usize {
        self.inner.lock().map_or(0, |sessions| sessions.timeouts)
    }

    fn overflows(&self) -> usize {
        self.inner.lock().map_or(0, |sessions| sessions.overflows)
    }
}

/// Opens `body` in place under `aead` and reports whether the tag
/// matched. The tag is checked in constant time inside the cipher; this
/// function only turns its result into a [`Choice`], without a branch, and
/// is not inlined, so `scripts/ct-check.sh` scans it
/// (`scripts/ct-scans/tls-resumption.scan`).
#[inline(never)]
fn open_sealed(aead: &Aes256Gcm, nonce: &[u8], aad: &[u8], body: &mut [u8], tag: &Tag) -> Choice {
    let opened = aead.open_in_place_detached(nonce, aad, body, tag);
    Choice::from(u8::from(opened.is_ok()))
}

/// A session ticket a client keeps to resume a session: the ticket the
/// server sent, the PSK it stands for, and what the session agreed.
///
/// The PSK lives in a zeroed heap allocation and is wiped when the ticket
/// is dropped. Use a ticket once: a server may refuse a second use, and
/// two ClientHellos carrying one ticket can be linked (§4.3.11.1).
pub struct Ticket {
    pub(crate) suite: CipherSuite,
    pub(crate) psk: ResumptionPsk,
    pub(crate) identity: Vec<u8>,
    pub(crate) age_add: u32,
    pub(crate) lifetime: u32,
    pub(crate) received: UnixTime,
    pub(crate) max_early_data: u32,
    pub(crate) group: Option<NamedGroup>,
    pub(crate) alpn: Option<Vec<u8>>,
    /// The server's `record_size_limit` in the session, which caps the
    /// client's 0-RTT records.
    pub(crate) record_size_limit: Option<u16>,
    /// The server's chain, shared with the connection and its other
    /// tickets, so a ticket costs no copy of it.
    pub(crate) server_certificates: Arc<[Certificate]>,
    /// The name the client sent in `server_name`, when the server
    /// acknowledged it.
    pub(crate) server_name: Option<String>,
}

impl Ticket {
    /// The name the client sent in `server_name` in the session, when the
    /// server acknowledged it (RFC 6066 §3): 0-RTT data under the ticket
    /// goes to that name alone (§4.6.1), as OpenSSL's client sends it.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// Whether 0-RTT data under the ticket may go to `server_name`, the
    /// name a ClientHello sends: the server acknowledged no name in the
    /// ticket's session, or this one, byte for byte (§4.6.1), as OpenSSL's
    /// client holds it.
    pub fn early_data_goes_to(&self, server_name: Option<&str>) -> bool {
        self.server_name
            .as_deref()
            .is_none_or(|name| Some(name) == server_name)
    }

    /// The cipher suite of the session; a resumption must use a suite
    /// with the same hash.
    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// The most 0-RTT bytes the ticket allows; 0 when it allows none.
    pub fn max_early_data(&self) -> u32 {
        self.max_early_data
    }

    /// How many seconds after it was received the ticket may be used: the
    /// server's `ticket_lifetime`, at most seven days.
    pub fn lifetime(&self) -> u32 {
        self.lifetime
    }

    /// When the client received the ticket, by the caller's clock.
    pub fn received(&self) -> UnixTime {
        self.received
    }

    /// The certificates the server presented in the session, end-entity
    /// first.
    pub fn server_certificates(&self) -> &[Certificate] {
        &self.server_certificates
    }

    /// Whether the ticket may still be used at `now` (§4.3.11.1); never
    /// one of lifetime 0, which says to discard it at once (§4.6.1).
    pub fn is_valid_at(&self, now: UnixTime) -> bool {
        self.lifetime > 0
            && now.0 >= self.received.0
            && now.0 - self.received.0 <= u64::from(self.lifetime)
    }

    /// The `obfuscated_ticket_age` of the ticket at `now`: its age in
    /// milliseconds plus `ticket_age_add`, modulo 2^32.
    pub(crate) fn obfuscated_age(&self, now: UnixTime) -> u32 {
        let age = now.0.saturating_sub(self.received.0).saturating_mul(1000);
        (age as u32).wrapping_add(self.age_add)
    }
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("suite", &self.suite)
            .field("lifetime", &self.lifetime)
            .field("received", &self.received)
            .field("max_early_data", &self.max_early_data)
            .finish_non_exhaustive()
    }
}

/// A TLS 1.2 session a client keeps to resume (RFC 5246 §7.4.1.2, RFC
/// 5077 §3.4): the session ID the server gave it or the ticket it sent, and
/// the session's master secret and suite.
///
/// The master secret lives in a zeroed heap allocation and is wiped when
/// the session is dropped. Only a session with the extended master secret
/// is kept (RFC 7627 §5.3).
pub struct Tls12Session {
    /// The server's session ID, or empty for a session the server gave a
    /// ticket for.
    pub(crate) id: Vec<u8>,
    pub(crate) ticket: Option<Vec<u8>>,
    pub(crate) state: Session12,
}

impl Tls12Session {
    /// The session's cipher suite, which a resumption runs again.
    pub fn suite(&self) -> Tls12CipherSuite {
        self.state.suite
    }

    /// How many seconds after it was made the session may be resumed: the
    /// ticket's lifetime hint, or two hours, at most seven days.
    pub fn lifetime(&self) -> u32 {
        self.state.lifetime
    }

    /// When the client made the session, by the caller's clock.
    pub fn received(&self) -> UnixTime {
        self.state.issued
    }

    /// The certificates the server presented, end-entity first.
    pub fn server_certificates(&self) -> &[Certificate] {
        &self.state.peer_chain
    }

    /// Whether the session may still be resumed at `now`.
    pub fn is_valid_at(&self, now: UnixTime) -> bool {
        now.0 >= self.state.issued.0
            && now.0 - self.state.issued.0 <= u64::from(self.state.lifetime)
    }
}

impl fmt::Debug for Tls12Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12Session")
            .field("suite", &self.state.suite)
            .field("id", &self.id.len())
            .field("ticket", &self.ticket.as_ref().map(Vec::len))
            .field("lifetime", &self.state.lifetime)
            .field("received", &self.state.issued)
            .finish_non_exhaustive()
    }
}

/// Where a client keeps its tickets, by the server name it sent: the
/// caller's store, which it can read and fill itself.
///
/// A client whose configuration has a store
/// ([`ClientConfigBuilder::session_store`](crate::ClientConfigBuilder::session_store))
/// puts each ticket a server sends into it, and takes one out for each new
/// connection to the same name, so each ticket is used once.
pub trait SessionStore: Send + Sync {
    /// Keeps `ticket`, received from the server the client named
    /// `server_name`.
    fn put(&self, server_name: Option<&str>, ticket: Ticket);

    /// Takes a ticket for `server_name` out of the store, the newest
    /// first.
    fn take(&self, server_name: Option<&str>) -> Option<Ticket>;

    /// Keeps a TLS 1.2 `session` made with the server the client named
    /// `server_name`. A store that does not keep TLS 1.2 sessions, as this
    /// default does not, leaves TLS 1.2 to full handshakes.
    fn put_tls12(&self, server_name: Option<&str>, session: Tls12Session) {
        let _ = (server_name, session);
    }

    /// Takes a TLS 1.2 session for `server_name` out of the store, the
    /// newest first. A client that resumes it puts it back, with the
    /// server's new ticket if it sent one, as a TLS 1.2 session may be
    /// resumed again.
    fn take_tls12(&self, server_name: Option<&str>) -> Option<Tls12Session> {
        let _ = server_name;
        None
    }
}

/// A [`SessionStore`] in memory that keeps the `capacity` newest TLS 1.3
/// tickets and TLS 1.2 sessions, together, and drops the oldest.
#[cfg(feature = "std")]
pub struct MemorySessionStore {
    capacity: usize,
    entries: std::sync::Mutex<alloc::collections::VecDeque<(Option<String>, Kept)>>,
}

/// What a [`MemorySessionStore`] keeps.
#[cfg(feature = "std")]
enum Kept {
    Ticket(Ticket),
    Tls12(Tls12Session),
}

#[cfg(feature = "std")]
impl MemorySessionStore {
    /// A store that keeps at most `capacity` tickets and sessions.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: std::sync::Mutex::new(alloc::collections::VecDeque::new()),
        }
    }

    /// How many tickets and sessions the store holds.
    pub fn len(&self) -> usize {
        self.entries.lock().map_or(0, |entries| entries.len())
    }

    /// Whether the store holds nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn keep(&self, server_name: Option<&str>, kept: Kept) {
        if self.capacity == 0 {
            return;
        }
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries.len() >= self.capacity {
            entries.pop_front();
        }
        entries.push_back((server_name.map(String::from), kept));
    }

    fn take_where(
        &self,
        server_name: Option<&str>,
        wanted: impl Fn(&Kept) -> bool,
    ) -> Option<Kept> {
        let mut entries = self.entries.lock().ok()?;
        let index = entries
            .iter()
            .rposition(|(name, kept)| name.as_deref() == server_name && wanted(kept))?;
        entries.remove(index).map(|(_, kept)| kept)
    }
}

#[cfg(feature = "std")]
impl SessionStore for MemorySessionStore {
    fn put(&self, server_name: Option<&str>, ticket: Ticket) {
        self.keep(server_name, Kept::Ticket(ticket));
    }

    fn take(&self, server_name: Option<&str>) -> Option<Ticket> {
        match self.take_where(server_name, |kept| matches!(kept, Kept::Ticket(_)))? {
            Kept::Ticket(ticket) => Some(ticket),
            Kept::Tls12(_) => None,
        }
    }

    fn put_tls12(&self, server_name: Option<&str>, session: Tls12Session) {
        self.keep(server_name, Kept::Tls12(session));
    }

    fn take_tls12(&self, server_name: Option<&str>) -> Option<Tls12Session> {
        match self.take_where(server_name, |kept| matches!(kept, Kept::Tls12(_)))? {
            Kept::Tls12(session) => Some(session),
            Kept::Ticket(_) => None,
        }
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for MemorySessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySessionStore")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

/// Decides whether a server that takes 0-RTT data may resume a sealed
/// ticket: once (§8.1), so that no ticket's 0-RTT data is taken twice, as
/// OpenSSL's server takes each ticket once with anti-replay on.
///
/// The server asks for each sealed ticket it opens within its lifetime,
/// before it checks the binder or decides on the 0-RTT data, so a
/// ClientHello whose data it refuses, for its ticket age or after a
/// HelloRetryRequest, still uses the ticket up: the client sends refused
/// data again after the handshake (§4.3.10), and a replay of that
/// ClientHello must not deliver it a second time. A ticket past `expires`
/// no longer opens and needs no record.
pub trait AntiReplay: Send + Sync {
    /// Records the ticket named `ticket`, and returns whether it is the
    /// first time: true resumes it, false makes a full handshake. A record
    /// must last until `expires`, the end of the ticket's lifetime; an
    /// implementation that cannot keep one must return false, and false
    /// for that ticket until `expires`.
    fn first_use(&self, ticket: &[u8; 32], expires: UnixTime, now: UnixTime) -> bool;
}

/// An [`AntiReplay`] that records each sealed ticket the server resumes
/// until the ticket expires.
///
/// It holds at most `capacity` records, each a ticket's 32-byte name and
/// an 8-byte expiry in a hash set and a heap, about 100 bytes with their
/// overhead, so 4,096 records take about 400 KiB. When it is full, it
/// refuses the ticket, and from then on every ticket that expires no later,
/// as it cannot tell them from the one it could not record: it fails
/// closed, and a flood of tickets costs resumption and 0-RTT and nothing
/// else.
#[cfg(feature = "std")]
pub struct StrikeRegister {
    capacity: usize,
    inner: std::sync::Mutex<Strikes>,
}

#[cfg(feature = "std")]
#[derive(Default)]
struct Strikes {
    seen: std::collections::HashSet<[u8; 32]>,
    /// The records, the first to expire on top.
    order: alloc::collections::BinaryHeap<core::cmp::Reverse<(UnixTime, [u8; 32])>>,
    /// The latest expiry of a ticket refused for want of room: every ticket
    /// that expires no later is refused.
    refused_through: Option<UnixTime>,
}

#[cfg(feature = "std")]
impl StrikeRegister {
    /// A register of at most `capacity` records.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: std::sync::Mutex::new(Strikes::default()),
        }
    }

    /// How many records the register holds.
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |strikes| strikes.order.len())
    }

    /// Whether the register holds no record.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(feature = "std")]
impl AntiReplay for StrikeRegister {
    fn first_use(&self, ticket: &[u8; 32], expires: UnixTime, now: UnixTime) -> bool {
        let Ok(mut strikes) = self.inner.lock() else {
            return false;
        };
        while let Some(&core::cmp::Reverse((until, name))) = strikes.order.peek() {
            if until >= now {
                break;
            }
            strikes.order.pop();
            strikes.seen.remove(&name);
        }
        if strikes.seen.contains(ticket) || strikes.refused_through >= Some(expires) {
            return false;
        }
        if strikes.order.len() >= self.capacity {
            strikes.refused_through = Some(expires);
            return false;
        }
        strikes.seen.insert(*ticket);
        strikes.order.push(core::cmp::Reverse((expires, *ticket)));
        true
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for StrikeRegister {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StrikeRegister")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}
