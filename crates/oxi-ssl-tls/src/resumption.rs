//! Session resumption (RFC 9846 §2.2, §4.7.1) and 0-RTT anti-replay (§8).
//!
//! A server's tickets are stateless: each one seals the ticket's PSK and
//! the session's parameters with AES-256-GCM under a [`TicketKey`] the
//! server holds, and the server keeps no record of the tickets it issued.
//! A client keeps each ticket it receives as a [`Ticket`] in a
//! [`SessionStore`] the caller can see, and takes one out to resume.
//!
//! A server that accepts 0-RTT data asks an [`AntiReplay`] whether it has
//! seen the ClientHello before (§8.2). [`StrikeRegister`] records the
//! `ClientHello.random` of each ClientHello whose 0-RTT data it accepts,
//! for as long as the freshness check of §8.3 would still pass a replay of
//! it, and holds at most a fixed number of them.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{Aead, Aes256Gcm, Tag};
use oxi_ssl_x509::Certificate;
use subtle::Choice;
use zeroize::{Zeroize, Zeroizing};

use crate::codec::Reader;
use crate::{CipherSuite, Error, NamedGroup, ResumptionPsk, UnixTime};

/// The longest a ticket may be used, from its issue (§4.7.1): seven days.
pub(crate) const MAX_TICKET_LIFETIME: u32 = 604_800;

/// How far, in seconds, the age a client reports for a ticket may stray
/// from the age the server measures before the server refuses its 0-RTT
/// data (§8.3): "on the order of ten seconds".
pub(crate) const TICKET_AGE_TOLERANCE: u64 = 10;

const NAME_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// What a sealed ticket adds to its plaintext: the key's name, the nonce,
/// and the tag.
const SEAL_OVERHEAD: usize = NAME_LEN + NONCE_LEN + TAG_LEN;
/// The version of the plaintext layout below.
const FORMAT: u8 = 1;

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
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails.
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut name = [0u8; NAME_LEN];
        rng.fill_bytes(&mut name).map_err(|_| Error::Random)?;
        let mut key = Box::new([0u8; 32]);
        let filled = rng.fill_bytes(&mut key[..]);
        let made = filled.map(|()| Self::new(name, &key));
        key.zeroize();
        made.map_err(|_| Error::Random)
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

    fn find(&self, name: &[u8]) -> Option<&TicketKey> {
        core::iter::once(&self.current)
            .chain(&self.previous)
            .map(|key| &**key)
            .find(|key| key.name[..] == *name)
    }
}

/// What a server's ticket holds: the ticket's PSK and what the session
/// that issued it agreed.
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
    pub(crate) client_chain: Vec<Certificate>,
}

/// Appends to a buffer whose capacity was reserved for exactly what is
/// written, so no secret byte is left behind in a freed allocation.
struct Exact<'a>(&'a mut Vec<u8>);

impl Exact<'_> {
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn u24(&mut self, value: usize) {
        self.bytes(&(value as u32).to_be_bytes()[1..]);
    }
}

impl SessionState {
    fn plaintext_len(&self, chain: &[&[u8]]) -> usize {
        1 + 2
            + 1
            + self.psk.as_bytes().len()
            + 8
            + 4
            + 4
            + 4
            + 2
            + 1
            + self.alpn.as_ref().map_or(0, Vec::len)
            + 3
            + chain.iter().map(|der| 3 + der.len()).sum::<usize>()
    }

    /// The ticket: the key's name, a nonce from `rng`, and this state
    /// sealed under `keys`' current key with the name as additional data.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails, and [`Error::InvalidConfig`]
    /// when the ticket would be over 65,535 bytes, which only a long
    /// client certificate chain makes happen; the server then sends no
    /// ticket.
    pub(crate) fn seal(&self, keys: &TicketKeys, rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
        let chain: Vec<&[u8]> = self.client_chain.iter().map(Certificate::to_der).collect();
        let body = self.plaintext_len(&chain);
        let total = SEAL_OVERHEAD + body;
        if total > 0xffff {
            return Err(Error::InvalidConfig);
        }
        let key = &keys.current;
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce).map_err(|_| Error::Random)?;
        let mut out = Vec::with_capacity(total);
        let mut w = Exact(&mut out);
        w.bytes(&key.name);
        w.bytes(&nonce);
        w.bytes(&[FORMAT]);
        w.bytes(&self.suite.code().to_be_bytes());
        w.bytes(&[self.psk.as_bytes().len() as u8]);
        w.bytes(self.psk.as_bytes());
        w.bytes(&self.issued.0.to_be_bytes());
        w.bytes(&self.lifetime.to_be_bytes());
        w.bytes(&self.age_add.to_be_bytes());
        w.bytes(&self.max_early_data.to_be_bytes());
        w.bytes(&self.group.map_or(0, NamedGroup::code).to_be_bytes());
        let alpn = self.alpn.as_deref().unwrap_or_default();
        w.bytes(&[alpn.len() as u8]);
        w.bytes(alpn);
        w.u24(chain.iter().map(|der| 3 + der.len()).sum());
        for der in &chain {
            w.u24(der.len());
            w.bytes(der);
        }
        let (head, plaintext) = out.split_at_mut(NAME_LEN + NONCE_LEN);
        let Ok(tag) = key
            .aead
            .seal_in_place_detached(&nonce, &head[..NAME_LEN], plaintext)
        else {
            out.zeroize();
            return Err(Error::InvalidConfig);
        };
        out.extend_from_slice(tag.as_bytes());
        Ok(out)
    }

    /// Opens a ticket sealed under one of `keys`, or `None` for a ticket no
    /// key of the server sealed or one that fails its tag: a ticket the
    /// server cannot open is passed over (§4.3.11).
    pub(crate) fn open(keys: &TicketKeys, ticket: &[u8]) -> Option<Self> {
        if ticket.len() < SEAL_OVERHEAD {
            return None;
        }
        let (name, rest) = ticket.split_at(NAME_LEN);
        let key = keys.find(name)?;
        let (nonce, rest) = rest.split_at(NONCE_LEN);
        let (sealed, tag) = rest.split_at(rest.len() - TAG_LEN);
        let tag = Tag::from(<[u8; TAG_LEN]>::try_from(tag).ok()?);
        let mut body = Zeroizing::new(Vec::with_capacity(sealed.len()));
        body.extend_from_slice(sealed);
        if !bool::from(open_sealed(&key.aead, nonce, name, &mut body, &tag)) {
            return None;
        }
        Self::decode(&body)
    }

    fn decode(body: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(body);
        if reader.u8().ok()? != FORMAT {
            return None;
        }
        let suite = CipherSuite::from_code(reader.u16().ok()?)?;
        let psk = ResumptionPsk::from_bytes(suite, reader.vec8(0, 0xff).ok()?).ok()?;
        let issued = UnixTime(u64::from_be_bytes(*reader.array::<8>().ok()?));
        let lifetime = reader.u32().ok()?;
        let age_add = reader.u32().ok()?;
        let max_early_data = reader.u32().ok()?;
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
        Some(Self {
            suite,
            psk,
            issued,
            lifetime,
            age_add,
            max_early_data,
            group,
            alpn: (!alpn.is_empty()).then(|| alpn.to_vec()),
            client_chain,
        })
    }
}

/// Opens `body` in place under `aead` and reports whether the tag
/// matched. The tag is checked in constant time inside the cipher; this
/// function only turns its result into a [`Choice`], without a branch, and
/// is not inlined, so `scripts/ct-check.sh` scans it
/// (`scripts/ct-scans/tls-resumption.scan`).
#[inline(never)]
fn open_sealed(aead: &Aes256Gcm, nonce: &[u8], name: &[u8], body: &mut [u8], tag: &Tag) -> Choice {
    let opened = aead.open_in_place_detached(nonce, name, body, tag);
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
    pub(crate) server_certificates: Vec<Certificate>,
}

impl Ticket {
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

    /// Whether the ticket may still be used at `now` (§4.3.11.1).
    pub fn is_valid_at(&self, now: UnixTime) -> bool {
        now.0 >= self.received.0 && now.0 - self.received.0 <= u64::from(self.lifetime)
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
}

/// A [`SessionStore`] in memory that keeps the `capacity` newest tickets
/// and drops the oldest.
#[cfg(feature = "std")]
pub struct MemorySessionStore {
    capacity: usize,
    tickets:
        std::sync::Mutex<alloc::collections::VecDeque<(Option<alloc::string::String>, Ticket)>>,
}

#[cfg(feature = "std")]
impl MemorySessionStore {
    /// A store that keeps at most `capacity` tickets.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tickets: std::sync::Mutex::new(alloc::collections::VecDeque::new()),
        }
    }

    /// How many tickets the store holds.
    pub fn len(&self) -> usize {
        self.tickets.lock().map_or(0, |tickets| tickets.len())
    }

    /// Whether the store holds no ticket.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(feature = "std")]
impl SessionStore for MemorySessionStore {
    fn put(&self, server_name: Option<&str>, ticket: Ticket) {
        if self.capacity == 0 {
            return;
        }
        let Ok(mut tickets) = self.tickets.lock() else {
            return;
        };
        if tickets.len() >= self.capacity {
            tickets.pop_front();
        }
        tickets.push_back((server_name.map(alloc::string::String::from), ticket));
    }

    fn take(&self, server_name: Option<&str>) -> Option<Ticket> {
        let mut tickets = self.tickets.lock().ok()?;
        let index = tickets
            .iter()
            .rposition(|(name, _)| name.as_deref() == server_name)?;
        tickets.remove(index).map(|(_, ticket)| ticket)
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

/// Decides whether a server may accept the 0-RTT data of a ClientHello: at
/// most once for any one ClientHello (§8).
///
/// The server asks only for a ClientHello whose PSK binder it has checked
/// and whose ticket age passed the freshness check of §8.3, so a replay
/// that arrives after `expires` fails that check and needs no record.
pub trait AntiReplay: Send + Sync {
    /// Records the ClientHello with `client_random`, and returns whether it
    /// is the first time: true accepts its 0-RTT data. A record must last
    /// until `expires`; an implementation that cannot keep one must return
    /// false.
    fn first_use(&self, client_random: &[u8; 32], expires: UnixTime, now: UnixTime) -> bool;
}

/// An [`AntiReplay`] that records the `ClientHello.random` of each
/// ClientHello whose 0-RTT data the server accepts (§8.2), until the
/// freshness window of its ticket has passed.
///
/// It holds at most `capacity` records, each 32 bytes of random and an
/// 8-byte expiry in a hash set and a queue, about 100 bytes with their
/// overhead, so 4,096 records take about 400 KiB. When it is full, every
/// 0-RTT offer is refused until records expire: the handshakes still
/// resume, as 1-RTT, so a flood of ClientHellos costs 0-RTT and nothing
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
    /// The records in the order they were made, which is their order of
    /// expiry to within the freshness tolerance.
    order: alloc::collections::VecDeque<([u8; 32], UnixTime)>,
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
    fn first_use(&self, client_random: &[u8; 32], expires: UnixTime, now: UnixTime) -> bool {
        let Ok(mut strikes) = self.inner.lock() else {
            return false;
        };
        while let Some(&(random, until)) = strikes.order.front() {
            if until >= now {
                break;
            }
            strikes.order.pop_front();
            strikes.seen.remove(&random);
        }
        if strikes.seen.contains(client_random) || strikes.order.len() >= self.capacity {
            return false;
        }
        strikes.seen.insert(*client_random);
        strikes.order.push_back((*client_random, expires));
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
