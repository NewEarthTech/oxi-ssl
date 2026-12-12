//! Splitting a received byte stream into records (RFC 9846 §5.1), and the
//! read side of the record layer on top of it.

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use zeroize::Zeroize;

use crate::message_log::{Direction, MessageKind, MessageLog};
use crate::record::{HEADER_LEN, MAX_CIPHERTEXT_LEN, MAX_INNER_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN};
use crate::suite::TAG_LEN;
use crate::tls12::record::{MAX_CIPHERTEXT_LEN as MAX_CIPHERTEXT_LEN_12, Opener12};
use crate::{
    Alert, ContentType, Error, HandshakeMessage, HandshakeReassembler, Opener, Plaintext, Record,
};

/// The most compatibility `change_cipher_spec` records dropped in a row:
/// both oracles finish a handshake after 32 and refuse the 33rd with
/// `unexpected_message`.
const MAX_CHANGE_CIPHER_SPECS: u8 = 32;

/// Wipes every byte of `buffer`'s allocation, its spare capacity included,
/// and empties it, keeping the allocation.
pub(crate) fn wipe(buffer: &mut Vec<u8>) {
    zero_allocation(buffer);
    buffer.clear();
}

/// Zeroes the whole of `buffer`'s allocation as one slice, which `zeroize`
/// writes with a `memset` behind its optimization barrier (`zeroize` on the
/// `Vec` writes one volatile byte at a time), and leaves `buffer` as long
/// as its capacity.
fn zero_allocation(buffer: &mut Vec<u8>) {
    buffer.resize(buffer.capacity(), 0);
    buffer.as_mut_slice().zeroize();
}

/// Drops the bytes of `buffer` before `start`, wiping them, and appends
/// `bytes`. A buffer that must grow moves to a new allocation and wipes
/// the old one, so no freed block keeps a byte that was received.
pub(crate) fn append_wiping(buffer: &mut Vec<u8>, start: &mut usize, bytes: &[u8]) {
    let live = buffer.len() - *start;
    let needed = live + bytes.len();
    if needed > buffer.capacity() {
        let mut grown = Vec::with_capacity(needed.max(2 * buffer.capacity()));
        grown.extend_from_slice(&buffer[*start..]);
        wipe(buffer);
        *buffer = grown;
    } else if *start > 0 {
        buffer.copy_within(*start.., 0);
        buffer[live..].zeroize();
        buffer.truncate(live);
    }
    *start = 0;
    buffer.extend_from_slice(bytes);
}

/// What a record's version must be as the connection goes on, as both
/// oracles hold it (docs/research/tls13-oracle.md and tls12-oracle.md,
/// "Record versions").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RecordVersions {
    /// Before the peer's first record: any version starting with 3. One that
    /// does not starts no TLS record: [`Error::NotTls`], with no alert, as
    /// the peer does not speak TLS.
    #[default]
    First,
    /// After it, until the connection settles on a version: any version
    /// starting with 3; another is [`Error::UnexpectedRecord`].
    Pending,
    /// TLS 1.3, from the first key the reader opens with: at the header, a
    /// record of a type the reader does not take at that point is refused
    /// whatever its version ([`Error::UnexpectedRecord`]), and then one of a
    /// version other than 0x0303 ([`Error::LegacyRecordVersion`], RFC 9846
    /// §5.1).
    Tls13,
    /// TLS 1.2, once chosen: 0x0303 alone (RFC 5246 §6.2.1), checked at the
    /// header before the record's type and length, [`Error::RecordVersion`];
    /// an alert in the clear may carry any version starting with 3.
    Tls12,
}

/// What a reader takes as a record's header arrives.
#[derive(Clone, Copy, Debug, Default)]
struct HeaderRules {
    /// Whether the reader's side is protected.
    protected: bool,
    /// Whether a compatibility `change_cipher_spec` is taken.
    change_cipher_spec: bool,
    /// Whether an alert in the clear is taken once records are protected.
    clear_alerts: bool,
    /// Whether part of a handshake message has been read.
    message_pending: bool,
}

impl HeaderRules {
    /// Refuses a TLS 1.3 record at its header: one of a type the reader
    /// does not take at this point whatever its version, and then one of a
    /// version other than 0x0303, in the order both oracles refuse them,
    /// before reading the fragment.
    fn check_tls13(
        self,
        content_type: Option<ContentType>,
        header: &[u8; HEADER_LEN],
    ) -> Result<(), Error> {
        match content_type {
            Some(ContentType::ApplicationData) => {}
            Some(ContentType::ChangeCipherSpec) if self.message_pending => {
                return Err(Error::IncompleteHandshakeMessage);
            }
            Some(ContentType::ChangeCipherSpec) if self.change_cipher_spec => {}
            Some(ContentType::ChangeCipherSpec) => return Err(Error::InvalidChangeCipherSpec),
            Some(ContentType::Alert) if self.change_cipher_spec && self.clear_alerts => {}
            _ => return Err(Error::UnexpectedRecord),
        }
        if header[1..3] != [3, 3] {
            return Err(Error::LegacyRecordVersion);
        }
        Ok(())
    }
}

/// A record header that has arrived with all of its fragment.
struct Framed {
    /// The header's type, `None` for one TLS does not define, which only a
    /// TLS 1.2 reader whose peer's records are protected frames.
    content_type: Option<ContentType>,
    header: [u8; HEADER_LEN],
    /// Where the fragment sits in the deframer's buffer.
    fragment: Range<usize>,
}

/// Splits the bytes received from a peer, in chunks of any size, into
/// whole records.
///
/// A record is refused as soon as its header arrives if its type is not
/// one TLS 1.3 defines (`unexpected_message`) or its length is over the
/// limit for its type: 2^14 + 256 bytes for `application_data`, the outer
/// type of every protected record, and 2^14 for the others
/// (`record_overflow`). [`finish`](Deframer::finish) refuses a stream that
/// ends inside a record. A header whose version does not start with 3
/// starts no TLS record: before the peer's first record the peer does not
/// speak TLS, and after it the header is refused with
/// `unexpected_message`. A [`RecordReader`] holds the version further, as
/// both oracles do once the connection settles on one: in TLS 1.3 a record
/// it takes must carry 0x0303, or it is refused with `decode_error` before
/// it is opened, and in TLS 1.2 every record must, or it is refused with
/// `protocol_version` at its header (docs/research/tls13-oracle.md).
///
/// After an error the stream cannot be trusted, so the connection ends.
#[derive(Default)]
pub struct Deframer {
    buffer: Vec<u8>,
    /// Where the first byte not yet returned in a record sits.
    start: usize,
    versions: RecordVersions,
}

impl Deframer {
    /// An empty deframer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends received bytes. Take every whole record with
    /// [`next_record`](Deframer::next_record) before the next push, so the
    /// buffer holds at most one partial record and the new bytes.
    ///
    /// The bytes of records already returned are wiped, and so is every
    /// byte left when the deframer is dropped.
    pub fn push(&mut self, bytes: &[u8]) {
        append_wiping(&mut self.buffer, &mut self.start, bytes);
    }

    /// The next whole record, or `None` until more bytes arrive.
    ///
    /// # Errors
    ///
    /// For a header whose version does not start with 3, [`Error::NotTls`]
    /// before the first record, then [`Error::UnexpectedRecord`];
    /// [`Error::UnexpectedRecord`] for an unknown content type; and
    /// [`Error::RecordOverflow`] for a length over the limit of the type.
    pub fn next_record(&mut self) -> Result<Option<Record<'_>>, Error> {
        let rules = HeaderRules::default();
        let Some(framed) = self.next_framed(MAX_CIPHERTEXT_LEN, MAX_PLAINTEXT_LEN, rules)? else {
            return Ok(None);
        };
        let Some(content_type) = framed.content_type else {
            return Err(Error::UnexpectedRecord);
        };
        Ok(Some(Record {
            content_type,
            header: framed.header,
            fragment: &mut self.buffer[framed.fragment],
        }))
    }

    /// Refuses, from now on, a header of a version other than 0x0303 with
    /// [`Error::RecordVersion`], but for an alert in the clear: TLS 1.2 was
    /// chosen.
    pub(crate) fn set_tls12(&mut self) {
        self.versions = RecordVersions::Tls12;
    }

    /// Holds TLS 1.3's records to 0x0303 from now on, unless the version is
    /// settled already.
    fn settle_tls13(&mut self) {
        if matches!(
            self.versions,
            RecordVersions::First | RecordVersions::Pending
        ) {
            self.versions = RecordVersions::Tls13;
        }
    }

    /// Checks, when the transport has closed, that no partial record is
    /// left.
    ///
    /// # Errors
    ///
    /// [`Error::TruncatedRecord`] if the stream ended inside a record.
    pub fn finish(&self) -> Result<(), Error> {
        if self.start < self.buffer.len() {
            Err(Error::TruncatedRecord)
        } else {
            Ok(())
        }
    }

    /// The next whole record, refused at its header for its version and,
    /// in TLS 1.3, its type as [`RecordVersions`] and `rules` say, and if it
    /// is longer than its type allows: `application_data_limit` for
    /// `application_data`, and `other_limit` for the others.
    fn next_framed(
        &mut self,
        application_data_limit: usize,
        other_limit: usize,
        rules: HeaderRules,
    ) -> Result<Option<Framed>, Error> {
        let available = &self.buffer[self.start..];
        let Some(&header) = available.first_chunk::<HEADER_LEN>() else {
            return Ok(None);
        };
        match self.versions {
            RecordVersions::First if header[1] != 3 => return Err(Error::NotTls),
            RecordVersions::Pending if header[1] != 3 => return Err(Error::UnexpectedRecord),
            RecordVersions::Tls12
                if header[1..3] != [3, 3]
                    && !(header[0] == ContentType::Alert.code()
                        && !rules.protected
                        && header[1] == 3) =>
            {
                return Err(Error::RecordVersion);
            }
            _ => {}
        }
        let content_type = ContentType::from_code(header[0]);
        match self.versions {
            RecordVersions::Tls13 => rules.check_tls13(content_type, &header)?,
            RecordVersions::Tls12 if rules.protected => {}
            _ if content_type.is_none() => return Err(Error::UnexpectedRecord),
            _ => {}
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let limit = match content_type {
            Some(ContentType::ApplicationData) => application_data_limit,
            _ => other_limit,
        };
        if length > limit {
            return Err(Error::RecordOverflow);
        }
        if available.len() < HEADER_LEN + length {
            return Ok(None);
        }
        let begin = self.start + HEADER_LEN;
        self.start = begin + length;
        if self.versions == RecordVersions::First {
            self.versions = RecordVersions::Pending;
        }
        Ok(Some(Framed {
            content_type,
            header,
            fragment: begin..self.start,
        }))
    }
}

impl Drop for Deframer {
    fn drop(&mut self) {
        wipe(&mut self.buffer);
    }
}

impl fmt::Debug for Deframer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Deframer")
            .field("buffered", &(self.buffer.len() - self.start))
            .finish()
    }
}

/// The read side of the record layer: deframes the peer's bytes, opens
/// protected records, and passes over the compatibility
/// `change_cipher_spec` (Appendix E.4).
///
/// Before [`set_opener`](RecordReader::set_opener) it yields plaintext
/// handshake and alert records, and refuses application data in the clear,
/// at its header with `record_overflow` if it claims over 2^14 bytes as
/// both oracles do; after it, only protected records, so a
/// record in the clear is `unexpected_message`, as both oracles answer it,
/// with one exception on a reader that
/// [`allow_clear_alerts`](RecordReader::allow_clear_alerts) turned on: an
/// alert in the clear while the handshake is in progress, which a client
/// that fails before its second flight sends (both oracles' clients do, and
/// both oracles' servers read one as the client's alert). A client reads
/// none: both oracles' clients answer an alert in the clear after the
/// ServerHello with `unexpected_message`, as the record type an encrypted
/// handshake allows is application_data (RFC 9846 §5, §5.2). Application
/// data never arrives in the clear.
///
/// While [`allow_change_cipher_spec`](RecordReader::allow_change_cipher_spec)
/// is on, from the first ClientHello until the peer's Finished, a
/// `change_cipher_spec` record holding the single byte 1 is dropped, up to
/// 32 in a row, as both oracles do (§5); the 33rd is refused. Any other
/// `change_cipher_spec` record, and every one while it is off, is
/// `unexpected_message`.
///
/// In a TLS 1.2 handshake `change_cipher_spec` is a message of its own,
/// which the reader returns once it arrives in the clear on a handshake
/// message boundary; from it on, every record of every type is protected
/// under the TLS 1.2 opener the handshake installs, and may hold up to
/// 2^14 + 2048 bytes (RFC 5246 §6.2.3). Each is opened before its type is
/// looked at, a type TLS does not define and `change_cipher_spec` included,
/// so one that does not open is `bad_record_mac`, as both oracles answer.
///
/// A record's version is held as [`Deframer`] says, in TLS 1.3 from the
/// first key the reader opens with, and in TLS 1.2 once it is chosen.
///
/// After an error the connection ends; the reader cannot go on.
#[derive(Default)]
pub struct RecordReader {
    deframer: Deframer,
    opener: Option<RecordOpener>,
    change_cipher_spec: bool,
    /// Whether an alert in the clear is read while `change_cipher_spec` is
    /// on, once records are protected: a server's reader.
    clear_alerts: bool,
    /// Whether a `change_cipher_spec` record is a TLS 1.2 handshake
    /// event: returned to the caller rather than dropped or refused.
    deliver_change_cipher_spec: bool,
    /// How many `change_cipher_spec` records were dropped since the last
    /// record of another type.
    change_cipher_specs_dropped: u8,
    /// How many bytes of protected records may still be dropped unread
    /// before record protection starts, each counted as its length less a
    /// tag; `None` drops none.
    early_data_skip: Option<usize>,
    /// How many bytes of protected records that fail to open may still be
    /// dropped, counted the same way: the 0-RTT data a server refused
    /// without a HelloRetryRequest, until the first record that opens
    /// (§4.3.10); `None` once one opens.
    trial_skip: Option<usize>,
    /// The longest `TLSInnerPlaintext` a protected record may hold: the
    /// `record_size_limit` this side sent, once the peer agreed to it (RFC
    /// 8449), or 2^14 + 1.
    max_inner: Option<usize>,
    /// The most content a record may hold, its padding aside: the
    /// `max_fragment_length` both sides agreed (RFC 6066 §4).
    max_content: Option<usize>,
    /// Whether part of a handshake message has been read, so no record of
    /// another type may come, a dropped `change_cipher_spec` included.
    message_pending: bool,
}

impl RecordReader {
    /// A reader with no record protection, which refuses
    /// `change_cipher_spec`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends received bytes; see [`Deframer::push`].
    pub fn push(&mut self, bytes: &[u8]) {
        self.deframer.push(bytes);
    }

    /// Checks, when the transport has closed, that no partial record is
    /// left; see [`Deframer::finish`].
    ///
    /// # Errors
    ///
    /// [`Error::TruncatedRecord`] if the stream ended inside a record.
    pub fn finish(&self) -> Result<(), Error> {
        self.deframer.finish()
    }

    /// Opens every record from now on with `opener`, replacing (and wiping)
    /// any opener before it: at the start of record protection, and at
    /// each key change.
    pub fn set_opener(&mut self, opener: Opener) {
        self.opener = Some(RecordOpener::Tls13(opener));
        self.deframer.settle_tls13();
    }

    /// Opens every record from now on as TLS 1.2 protects it.
    pub(crate) fn set_opener12(&mut self, opener: Opener12) {
        self.opener = Some(RecordOpener::Tls12(opener));
    }

    /// Whether `change_cipher_spec` is a TLS 1.2 handshake message, which
    /// [`MessageReader::next_received`] returns.
    pub(crate) fn deliver_change_cipher_spec(&mut self, on: bool) {
        self.deliver_change_cipher_spec = on;
    }

    /// Refuses, from now on, a record of a version other than 0x0303 with
    /// [`Error::RecordVersion`] at its header, but for an alert in the clear,
    /// which may carry any version starting with 3, as both oracles hold a
    /// TLS 1.2 connection's records: TLS 1.2 was chosen.
    pub(crate) fn set_tls12(&mut self) {
        self.deframer.set_tls12();
    }

    /// Whether the handshake is in progress: a compatibility
    /// `change_cipher_spec` record is dropped, and, under
    /// [`allow_clear_alerts`](RecordReader::allow_clear_alerts), an alert
    /// in the clear is read. On from the first ClientHello until the peer's
    /// Finished.
    pub fn allow_change_cipher_spec(&mut self, allowed: bool) {
        self.change_cipher_spec = allowed;
    }

    /// Whether an alert in the clear is read once records are protected,
    /// while the handshake is in progress: on for a server, whose client
    /// may refuse its flight before the client has keys of its own; off
    /// for a client.
    pub fn allow_clear_alerts(&mut self, allowed: bool) {
        self.clear_alerts = allowed;
    }

    /// Drops protected records that arrive before record protection
    /// starts, up to `budget` bytes of them in all, each counted as its
    /// length less a 16-byte tag: the 0-RTT data a server skips after it
    /// answers a ClientHello offering early data with a HelloRetryRequest
    /// (§4.3.10). Past the budget a record is
    /// [`Error::TooMuchEarlyData`]; `None` ends the skipping.
    pub fn skip_early_data(&mut self, budget: Option<usize>) {
        self.early_data_skip = budget;
    }

    /// Drops protected records that fail to open, up to `budget` bytes of
    /// them in all, counted as [`skip_early_data`](Self::skip_early_data)
    /// counts them, until one opens: the 0-RTT data a server skips when it
    /// refuses it without a HelloRetryRequest, trying the handshake key on
    /// each record (§4.3.10). Past the budget a record that fails to open
    /// is [`Error::TooMuchEarlyData`], as OpenSSL's server ends it with
    /// `unexpected_message`.
    pub(crate) fn trial_skip(&mut self, budget: usize) {
        self.trial_skip = Some(budget);
    }

    /// Refuses, with `record_overflow`, every record from now on whose
    /// content, its padding aside, is over `limit` bytes: the
    /// `max_fragment_length` both sides agreed (RFC 6066 §4).
    pub(crate) fn set_fragment_limit(&mut self, limit: usize) {
        self.max_content = Some(limit);
    }

    /// Refuses with `record_overflow` a record of more content than the
    /// agreed `max_fragment_length`.
    fn check_content(&self, len: usize) -> Result<(), Error> {
        if self.max_content.is_some_and(|limit| len > limit) {
            return Err(Error::RecordOverflow);
        }
        Ok(())
    }

    /// Refuses, with `record_overflow`, every protected record from now on
    /// whose `TLSInnerPlaintext` is over `limit` bytes (RFC 8449 §4).
    pub(crate) fn set_record_limit(&mut self, limit: usize) {
        self.max_inner = Some(limit);
    }

    /// The next record's content, opened if it is protected, or `None`
    /// until more bytes arrive.
    ///
    /// # Errors
    ///
    /// The errors of [`Deframer::next_record`] and [`Opener::open`], and:
    /// [`Error::InvalidChangeCipherSpec`] for a `change_cipher_spec` record
    /// that is not allowed, or the 33rd in a row; [`Error::UnexpectedRecord`]
    /// for application data in the clear, a handshake record in the clear
    /// once records are protected, or an alert in the clear once they are
    /// and the handshake is over; and [`Error::EmptyRecord`] for a plaintext
    /// handshake or alert record with no content.
    pub fn next_plaintext(&mut self) -> Result<Option<Plaintext<'_>>, Error> {
        let Some((content_type, content)) = self.next_content(None)? else {
            return Ok(None);
        };
        Ok(Some(Plaintext {
            content_type,
            content: &self.deframer.buffer[content],
        }))
    }

    /// The next record's content type and where its content sits in the
    /// deframer's buffer. Nothing stays borrowed, so a loop may read the
    /// next record after a dropped one.
    ///
    /// With `log`, each record framed is logged as the message callback
    /// reports it: its header; then the inner content type of a protected
    /// TLS 1.3 record that opens, and of an alert in the clear read while
    /// records are protected, as both oracles report one; and a dropped
    /// compatibility `change_cipher_spec`. A record dropped unopened (0-RTT
    /// data refused) and a TLS 1.2 `change_cipher_spec` log their header
    /// alone, as the oracles report them.
    fn next_content(
        &mut self,
        mut log: Option<&mut MessageLog>,
    ) -> Result<Option<(ContentType, Range<usize>)>, Error> {
        loop {
            // An application_data record in the clear is TLSPlaintext, up to
            // 2^14 bytes; both oracles answer a longer one at its header
            // with record_overflow.
            let protected = self.opener.is_some() || self.early_data_skip.is_some();
            let (limit, other_limit) = match &self.opener {
                Some(RecordOpener::Tls12(_)) => (MAX_CIPHERTEXT_LEN_12, MAX_CIPHERTEXT_LEN_12),
                _ if protected => (MAX_CIPHERTEXT_LEN, MAX_PLAINTEXT_LEN),
                _ => (MAX_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN),
            };
            let rules = HeaderRules {
                protected: self.opener.is_some(),
                change_cipher_spec: self.change_cipher_spec,
                clear_alerts: self.clear_alerts,
                message_pending: self.message_pending,
            };
            let Some(framed) = self.deframer.next_framed(limit, other_limit, rules)? else {
                return Ok(None);
            };
            if let Some(log) = log.as_deref_mut() {
                log.header(Direction::Received, &framed.header);
            }
            let fragment = framed.fragment;
            if let Some(RecordOpener::Tls12(opener)) = &mut self.opener {
                let content = opener.open(
                    framed.header[0],
                    &mut self.deframer.buffer[fragment.clone()],
                )?;
                let content_type = match framed.content_type {
                    Some(ContentType::ChangeCipherSpec) => {
                        return Err(Error::InvalidChangeCipherSpec);
                    }
                    Some(content_type) => content_type,
                    None => return Err(Error::UnexpectedRecord),
                };
                self.check_content(content.len())?;
                let start = fragment.start + content.start;
                return Ok(Some((content_type, start..start + content.len())));
            }
            let Some(content_type) = framed.content_type else {
                return Err(Error::UnexpectedRecord);
            };
            if content_type == ContentType::ChangeCipherSpec {
                if self.message_pending {
                    return Err(Error::IncompleteHandshakeMessage);
                }
                if self.deliver_change_cipher_spec && self.opener.is_none() {
                    if self.deframer.buffer[fragment.clone()] != [1] {
                        return Err(Error::InvalidChangeCipherSpec);
                    }
                    return Ok(Some((ContentType::ChangeCipherSpec, fragment)));
                }
                if self.change_cipher_spec
                    && self.deframer.buffer[fragment] == [1]
                    && self.change_cipher_specs_dropped < MAX_CHANGE_CIPHER_SPECS
                {
                    self.change_cipher_specs_dropped += 1;
                    if let Some(log) = log.as_deref_mut() {
                        log.message(Direction::Received, MessageKind::ChangeCipherSpec, &[1]);
                    }
                    continue;
                }
                return Err(Error::InvalidChangeCipherSpec);
            }
            self.change_cipher_specs_dropped = 0;
            if content_type == ContentType::ApplicationData {
                // A record too short to hold a tag still counts a byte, so
                // that no run of them is skipped for free.
                let skipped = fragment.len().saturating_sub(TAG_LEN).max(1);
                let Some(RecordOpener::Tls13(opener)) = &mut self.opener else {
                    let Some(budget) = self.early_data_skip.as_mut() else {
                        return Err(Error::UnexpectedRecord);
                    };
                    *budget = budget.checked_sub(skipped).ok_or(Error::TooMuchEarlyData)?;
                    continue;
                };
                let opened = opener.open_in_place(
                    content_type,
                    &framed.header,
                    &mut self.deframer.buffer[fragment.clone()],
                );
                if opened == Err(Error::BadRecordMac)
                    && let Some(budget) = self.trial_skip.as_mut()
                {
                    *budget = budget.checked_sub(skipped).ok_or(Error::TooMuchEarlyData)?;
                    continue;
                }
                self.trial_skip = None;
                let (content_type, len) = opened?;
                if let Some(log) = log.as_deref_mut() {
                    log.inner_type(Direction::Received, content_type.code());
                }
                let limit = self.max_inner.unwrap_or(MAX_INNER_PLAINTEXT_LEN);
                if fragment.len().saturating_sub(TAG_LEN) > limit {
                    return Err(Error::RecordOverflow);
                }
                self.check_content(len)?;
                return Ok(Some((content_type, fragment.start..fragment.start + len)));
            }
            let clear_alert_allowed =
                content_type == ContentType::Alert && self.change_cipher_spec && self.clear_alerts;
            if self.opener.is_some() && !clear_alert_allowed {
                return Err(Error::UnexpectedRecord);
            }
            if fragment.is_empty() {
                return Err(Error::EmptyRecord);
            }
            self.check_content(fragment.len())?;
            if let (Some(log), true) = (log.as_deref_mut(), self.opener.is_some()) {
                log.inner_type(Direction::Received, content_type.code());
            }
            return Ok(Some((content_type, fragment)));
        }
    }
}

/// The opener of a [`RecordReader`]: a TLS 1.3 one, or a TLS 1.2 one.
pub(crate) enum RecordOpener {
    Tls13(Opener),
    Tls12(Opener12),
}

/// What a [`MessageReader`] read.
#[derive(Debug, PartialEq, Eq)]
pub enum Received<'a> {
    /// One whole handshake message.
    Handshake(HandshakeMessage<'a>),
    /// One alert.
    Alert(Alert),
    /// The content of one application data record, which may be empty.
    ApplicationData(&'a [u8]),
    /// A TLS 1.2 `change_cipher_spec` (RFC 5246 §7.1), returned only while
    /// the connection asks for it.
    ChangeCipherSpec,
}

/// The read side of a connection: a [`RecordReader`] and a
/// [`HandshakeReassembler`] in one, so handshake messages can never
/// interleave with other records or span a key change (§5.1).
///
/// While part of a handshake message has been read, any record of another
/// type is refused with `unexpected_message`, a compatibility
/// `change_cipher_spec` included, as both oracles refuse one between two
/// fragments of a message; and [`set_opener`](MessageReader::set_opener)
/// refuses a key change.
pub struct MessageReader {
    records: RecordReader,
    messages: HandshakeReassembler,
}

impl MessageReader {
    /// A reader with no record protection that refuses handshake messages
    /// with a body over `max_message_len` bytes.
    pub fn new(max_message_len: usize) -> Self {
        Self {
            records: RecordReader::new(),
            messages: HandshakeReassembler::new(max_message_len),
        }
    }

    /// Appends received bytes; see [`Deframer::push`].
    pub fn push(&mut self, bytes: &[u8]) {
        self.records.push(bytes);
    }

    /// Checks, when the transport has closed, that no partial record is
    /// left; see [`Deframer::finish`].
    ///
    /// # Errors
    ///
    /// [`Error::TruncatedRecord`] if the stream ended inside a record.
    pub fn finish(&self) -> Result<(), Error> {
        self.records.finish()
    }

    /// Opens every record from now on with `opener`; see
    /// [`RecordReader::set_opener`].
    ///
    /// # Errors
    ///
    /// [`Error::IncompleteHandshakeMessage`] if any byte of a handshake
    /// message is still unread: the message that changes the keys must
    /// end its record (§5.1).
    pub fn set_opener(&mut self, opener: Opener) -> Result<(), Error> {
        self.messages.check_boundary()?;
        self.records.set_opener(opener);
        Ok(())
    }

    /// See [`RecordReader::allow_change_cipher_spec`].
    pub fn allow_change_cipher_spec(&mut self, allowed: bool) {
        self.records.allow_change_cipher_spec(allowed);
    }

    /// See [`RecordReader::allow_clear_alerts`].
    pub fn allow_clear_alerts(&mut self, allowed: bool) {
        self.records.allow_clear_alerts(allowed);
    }

    /// Opens every record from now on as TLS 1.2 protects it.
    ///
    /// # Errors
    ///
    /// [`Error::IncompleteHandshakeMessage`] as for
    /// [`set_opener`](MessageReader::set_opener).
    pub(crate) fn set_opener12(&mut self, opener: Opener12) -> Result<(), Error> {
        self.messages.check_boundary()?;
        self.records.set_opener12(opener);
        Ok(())
    }

    /// See [`RecordReader::deliver_change_cipher_spec`].
    pub(crate) fn deliver_change_cipher_spec(&mut self, on: bool) {
        self.records.deliver_change_cipher_spec(on);
    }

    /// See [`RecordReader::set_tls12`].
    pub(crate) fn set_tls12(&mut self) {
        self.records.set_tls12();
    }

    /// See [`RecordReader::skip_early_data`].
    pub fn skip_early_data(&mut self, budget: Option<usize>) {
        self.records.skip_early_data(budget);
    }

    /// See [`RecordReader::trial_skip`].
    pub(crate) fn trial_skip(&mut self, budget: usize) {
        self.records.trial_skip(budget);
    }

    /// See [`RecordReader::set_fragment_limit`].
    pub(crate) fn set_fragment_limit(&mut self, limit: usize) {
        self.records.set_fragment_limit(limit);
    }

    /// See [`RecordReader::set_record_limit`].
    pub(crate) fn set_record_limit(&mut self, limit: usize) {
        self.records.set_record_limit(limit);
    }

    /// The next handshake message, alert, or application data, or `None`
    /// until more bytes arrive.
    ///
    /// # Errors
    ///
    /// The errors of [`RecordReader::next_plaintext`],
    /// [`HandshakeReassembler::next_message`], and [`Alert::parse`], and
    /// [`Error::IncompleteHandshakeMessage`] for a record of another type
    /// while part of a handshake message has been read.
    pub fn next_received(&mut self) -> Result<Option<Received<'_>>, Error> {
        self.next_received_logged(None)
    }

    /// [`next_received`](MessageReader::next_received), logging each
    /// record it reads to `log` as [`RecordReader::next_content`] does.
    pub(crate) fn next_received_logged(
        &mut self,
        mut log: Option<&mut MessageLog>,
    ) -> Result<Option<Received<'_>>, Error> {
        loop {
            if self.messages.has_message()? {
                return Ok(self.messages.next_message()?.map(Received::Handshake));
            }
            self.records.message_pending = !self.messages.is_on_boundary();
            let Some((content_type, content)) = self.records.next_content(log.as_deref_mut())?
            else {
                return Ok(None);
            };
            // The content is borrowed only on the paths that return it, so the
            // loop may read the next record after a handshake record.
            match content_type {
                ContentType::Handshake => {
                    self.messages.push(&self.records.deframer.buffer[content])
                }
                ContentType::Alert => {
                    self.messages.check_boundary()?;
                    let alert = Alert::parse(&self.records.deframer.buffer[content])?;
                    return Ok(Some(Received::Alert(alert)));
                }
                ContentType::ApplicationData => {
                    self.messages.check_boundary()?;
                    let content = &self.records.deframer.buffer[content];
                    return Ok(Some(Received::ApplicationData(content)));
                }
                ContentType::ChangeCipherSpec => {
                    self.messages.check_boundary()?;
                    return Ok(Some(Received::ChangeCipherSpec));
                }
            }
        }
    }
}

impl fmt::Debug for MessageReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageReader")
            .field("records", &self.records)
            .field("messages", &self.messages)
            .finish()
    }
}

impl fmt::Debug for RecordReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordReader")
            .field("deframer", &self.deframer)
            .field("protected", &self.opener.is_some())
            .field("change_cipher_spec", &self.change_cipher_spec)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{Deframer, RecordReader};
    use crate::record::{MAX_CIPHERTEXT_LEN, MAX_PLAINTEXT_LEN};
    use crate::{CipherSuite, ContentType, Error, Opener, Sealer, TrafficKeys, TrafficSecret};

    /// Records as (type, header, fragment).
    type Records = Vec<(ContentType, [u8; 5], Vec<u8>)>;

    /// Whole records, with every chunk pushed in turn.
    fn deframe(chunks: &[&[u8]]) -> Result<Records, Error> {
        let mut deframer = Deframer::new();
        let mut records = Vec::new();
        for chunk in chunks {
            deframer.push(chunk);
            while let Some(record) = deframer.next_record()? {
                records.push((record.content_type, record.header, record.fragment.to_vec()));
            }
        }
        deframer.finish()?;
        Ok(records)
    }

    fn stream() -> Vec<u8> {
        let mut stream = vec![22, 3, 1, 0, 3, 1, 2, 3];
        stream.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        stream.extend_from_slice(&[23, 3, 3, 0, 0]);
        stream.extend_from_slice(&[21, 3, 3, 0, 2, 2, 40]);
        stream.extend_from_slice(&[23, 3, 3, 1, 0]);
        stream.extend((0..=255).map(|byte: u8| byte));
        stream
    }

    #[test]
    fn a_stream_split_at_every_offset_gives_the_same_records() {
        let stream = stream();
        let whole = deframe(&[&stream]).expect("valid stream");
        assert_eq!(whole.len(), 5);
        assert_eq!(
            whole[0],
            (ContentType::Handshake, [22, 3, 1, 0, 3], vec![1, 2, 3])
        );
        assert_eq!(whole[2].2, Vec::<u8>::new());
        assert_eq!(whole[4].2.len(), 256);
        for split in 0..=stream.len() {
            let (head, tail) = stream.split_at(split);
            assert_eq!(
                deframe(&[head, tail]),
                Ok(whole.clone()),
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_stream_pushed_a_byte_at_a_time_gives_the_same_records() {
        let stream = stream();
        let bytes: Vec<&[u8]> = stream.chunks(1).collect();
        assert_eq!(deframe(&bytes), deframe(&[&stream]));
    }

    #[test]
    fn a_stream_ending_inside_a_record_is_truncated() {
        let stream = stream();
        for end in 1..stream.len() {
            let ends_on_a_record = [8, 14, 19, 26].contains(&end);
            let result = deframe(&[&stream[..end]]);
            if ends_on_a_record {
                assert!(result.is_ok(), "end {end}");
            } else {
                assert_eq!(result, Err(Error::TruncatedRecord), "end {end}");
            }
        }
    }

    #[test]
    fn an_unknown_content_type_is_refused_on_its_header() {
        for content_type in [0u8, 19, 24, 25, 255] {
            let mut deframer = Deframer::new();
            deframer.push(&[content_type, 3, 3, 0, 1]);
            assert_eq!(
                deframer.next_record().err(),
                Some(Error::UnexpectedRecord),
                "type {content_type}"
            );
        }
    }

    /// A header whose version does not start with 3 starts no TLS record,
    /// whatever its type: an HTTP request, text, or an SSL 2 or unknown
    /// version. Its first five bytes decide it.
    #[test]
    fn a_header_of_another_protocol_is_not_tls() {
        for (bytes, why) in [
            (&b"GET /"[..], "an HTTP request"),
            (b"HTTP/1.1 200 OK", "an HTTP response"),
            (&[22, 2, 0, 0, 1][..], "version 2.0"),
            (&[23, 4, 0, 0, 1], "version 4.0"),
            (&[0x80, 0x2e, 1, 3, 1], "an SSL 2 ClientHello"),
        ] {
            let mut deframer = Deframer::new();
            deframer.push(bytes);
            assert_eq!(deframer.next_record().err(), Some(Error::NotTls), "{why}");
        }
        for version in [[3, 0], [3, 1], [3, 3], [3, 4]] {
            let mut deframer = Deframer::new();
            deframer.push(&[22, version[0], version[1], 0, 1, 1]);
            assert!(deframer.next_record().is_ok(), "{version:?}");
        }
    }

    /// The peer speaks TLS once a record has come, so a header of another
    /// protocol after it is refused as a record: in TLS 1.2 for its
    /// version, otherwise as unexpected.
    #[test]
    fn a_header_of_another_protocol_after_a_record_is_refused() {
        for (tls12, expected) in [
            (false, Error::UnexpectedRecord),
            (true, Error::RecordVersion),
        ] {
            let mut deframer = Deframer::new();
            deframer.push(&[22, 3, 1, 0, 1, 1]);
            assert!(deframer.next_record().is_ok());
            if tls12 {
                deframer.set_tls12();
            }
            deframer.push(b"GET /");
            assert_eq!(deframer.next_record().err(), Some(expected), "{tls12}");
        }
    }

    #[test]
    fn an_oversized_record_is_refused_on_its_header() {
        let over = |content_type: u8, len: usize| {
            let mut deframer = Deframer::new();
            let mut header = vec![content_type, 3, 3];
            header.extend_from_slice(&(len as u16).to_be_bytes());
            deframer.push(&header);
            deframer.next_record().err()
        };
        assert_eq!(over(23, MAX_CIPHERTEXT_LEN), None);
        assert_eq!(
            over(23, MAX_CIPHERTEXT_LEN + 1),
            Some(Error::RecordOverflow)
        );
        for content_type in [20, 21, 22] {
            assert_eq!(over(content_type, MAX_PLAINTEXT_LEN), None);
            assert_eq!(
                over(content_type, MAX_PLAINTEXT_LEN + 1),
                Some(Error::RecordOverflow),
                "type {content_type}"
            );
        }
    }

    fn keys() -> TrafficKeys {
        TrafficSecret::from_bytes(CipherSuite::Aes128GcmSha256, &[0x33; 32])
            .expect("32 bytes")
            .traffic_keys()
            .expect("derives")
    }

    /// Every record's (type, content), or the first error.
    fn read_all(
        reader: &mut RecordReader,
        bytes: &[u8],
    ) -> Result<Vec<(ContentType, Vec<u8>)>, Error> {
        reader.push(bytes);
        let mut out = Vec::new();
        while let Some(plaintext) = reader.next_plaintext()? {
            out.push((plaintext.content_type, plaintext.content.to_vec()));
        }
        Ok(out)
    }

    const CCS: [u8; 6] = [20, 3, 3, 0, 1, 1];

    #[test]
    fn change_cipher_spec_is_dropped_while_allowed_however_often_it_comes() {
        let mut reader = RecordReader::new();
        reader.allow_change_cipher_spec(true);
        let mut bytes = CCS.to_vec();
        bytes.extend_from_slice(&[22, 3, 3, 0, 1, 9]);
        bytes.extend_from_slice(&CCS);
        bytes.extend_from_slice(&CCS);
        assert_eq!(
            read_all(&mut reader, &bytes),
            Ok(vec![(ContentType::Handshake, vec![9])])
        );
    }

    #[test]
    fn change_cipher_spec_is_refused_when_not_allowed_or_not_the_byte_1() {
        for (allowed, record) in [
            (false, &CCS[..]),
            (true, &[20, 3, 3, 0, 1, 2][..]),
            (true, &[20, 3, 3, 0, 2, 1, 1][..]),
            (true, &[20, 3, 3, 0, 0][..]),
        ] {
            let mut reader = RecordReader::new();
            reader.allow_change_cipher_spec(allowed);
            assert_eq!(
                read_all(&mut reader, record),
                Err(Error::InvalidChangeCipherSpec),
                "{allowed} {record:?}"
            );
        }
    }

    #[test]
    fn change_cipher_spec_is_dropped_between_protected_records() {
        let mut sealer = Sealer::new(keys());
        let mut bytes = CCS.to_vec();
        let _ = sealer
            .seal(ContentType::Handshake, b"fin", 0, &mut bytes)
            .expect("seals");
        let mut reader = RecordReader::new();
        reader.allow_change_cipher_spec(true);
        reader.set_opener(Opener::new(keys()));
        assert_eq!(
            read_all(&mut reader, &bytes),
            Ok(vec![(ContentType::Handshake, b"fin".to_vec())])
        );
    }

    #[test]
    fn application_data_in_the_clear_is_refused() {
        let mut reader = RecordReader::new();
        assert_eq!(
            read_all(&mut reader, &[23, 3, 3, 0, 1, 0]),
            Err(Error::UnexpectedRecord)
        );
    }

    #[test]
    fn plaintext_records_are_refused_once_records_are_protected() {
        for record in [&[22, 3, 3, 0, 1, 1][..], &[21, 3, 3, 0, 2, 2, 10][..]] {
            let mut reader = RecordReader::new();
            reader.set_opener(Opener::new(keys()));
            assert_eq!(
                read_all(&mut reader, record),
                Err(Error::UnexpectedRecord),
                "{record:?}"
            );
        }
    }

    #[test]
    fn empty_plaintext_handshake_and_alert_records_are_refused() {
        for record in [&[22, 3, 3, 0, 0][..], &[21, 3, 3, 0, 0][..]] {
            let mut reader = RecordReader::new();
            assert_eq!(read_all(&mut reader, record), Err(Error::EmptyRecord));
        }
    }

    #[test]
    fn a_new_opener_takes_over_from_the_next_record() {
        let second = || {
            TrafficSecret::from_bytes(CipherSuite::Aes128GcmSha256, &[0x44; 32])
                .expect("32 bytes")
                .traffic_keys()
                .expect("derives")
        };
        let mut bytes = Vec::new();
        let _ = Sealer::new(keys())
            .seal(ContentType::ApplicationData, b"old", 0, &mut bytes)
            .expect("seals");
        let mut reader = RecordReader::new();
        reader.set_opener(Opener::new(keys()));
        assert_eq!(
            read_all(&mut reader, &bytes),
            Ok(vec![(ContentType::ApplicationData, b"old".to_vec())])
        );
        let mut later = Vec::new();
        let _ = Sealer::new(second())
            .seal(ContentType::ApplicationData, b"new", 0, &mut later)
            .expect("seals");
        reader.set_opener(Opener::new(second()));
        assert_eq!(
            read_all(&mut reader, &later),
            Ok(vec![(ContentType::ApplicationData, b"new".to_vec())])
        );
    }

    #[test]
    fn early_data_records_are_dropped_up_to_the_budget() {
        let record = |len: usize| {
            let mut bytes = vec![23, 3, 3, 0, len as u8];
            bytes.resize(5 + len, 0xee);
            bytes
        };
        let mut reader = RecordReader::new();
        reader.skip_early_data(Some(8));
        reader.push(&record(20));
        reader.push(&[]);
        assert!(
            matches!(reader.next_plaintext(), Ok(None)),
            "a record of 20 counts 4 of 8"
        );
        reader.push(&record(20));
        assert!(matches!(reader.next_plaintext(), Ok(None)), "8 of 8");
        reader.push(&record(17));
        assert_eq!(reader.next_plaintext().err(), Some(Error::TooMuchEarlyData));
        let mut reader = RecordReader::new();
        reader.skip_early_data(Some(0));
        reader.push(&record(17));
        assert_eq!(
            reader.next_plaintext().err(),
            Some(Error::TooMuchEarlyData),
            "a budget of 0 skips none"
        );
        let mut reader = RecordReader::new();
        reader.skip_early_data(None);
        reader.push(&record(17));
        assert_eq!(reader.next_plaintext().err(), Some(Error::UnexpectedRecord));
    }

    fn change_cipher_spec() -> Vec<u8> {
        vec![20, 3, 3, 0, 1, 1]
    }

    #[test]
    fn thirty_two_change_cipher_specs_in_a_row_are_dropped_and_the_33rd_refused() {
        let mut reader = RecordReader::new();
        reader.allow_change_cipher_spec(true);
        for _ in 0..32 {
            reader.push(&change_cipher_spec());
        }
        reader.push(&[22, 3, 3, 0, 4, 1, 0, 0, 0]);
        assert!(matches!(reader.next_plaintext(), Ok(Some(_))), "32 dropped");
        for _ in 0..32 {
            reader.push(&change_cipher_spec());
        }
        assert!(
            matches!(reader.next_plaintext(), Ok(None)),
            "the count restarts"
        );
        reader.push(&change_cipher_spec());
        assert_eq!(
            reader.next_plaintext().err(),
            Some(Error::InvalidChangeCipherSpec)
        );
    }

    #[test]
    fn a_clear_alert_is_read_by_a_server_during_the_handshake_only() {
        let mut reader = RecordReader::new();
        reader.set_opener(Opener::new(keys()));
        reader.allow_change_cipher_spec(true);
        reader.push(&[21, 3, 3, 0, 2, 2, 40]);
        assert_eq!(
            reader.next_plaintext().err(),
            Some(Error::UnexpectedRecord),
            "a client's reader"
        );
        let mut reader = RecordReader::new();
        reader.set_opener(Opener::new(keys()));
        reader.allow_change_cipher_spec(true);
        reader.allow_clear_alerts(true);
        reader.push(&[21, 3, 3, 0, 2, 2, 40]);
        let alert = reader.next_plaintext().expect("read").expect("an alert");
        assert_eq!(
            (alert.content_type, alert.content),
            (ContentType::Alert, &[2, 40][..])
        );
        reader.allow_change_cipher_spec(false);
        reader.push(&[21, 3, 3, 0, 2, 2, 40]);
        assert_eq!(reader.next_plaintext().err(), Some(Error::UnexpectedRecord));
        let mut reader = RecordReader::new();
        reader.set_opener(Opener::new(keys()));
        reader.allow_change_cipher_spec(true);
        reader.allow_clear_alerts(true);
        reader.push(&[22, 3, 3, 0, 4, 1, 0, 0, 0]);
        assert_eq!(reader.next_plaintext().err(), Some(Error::UnexpectedRecord));
    }

    #[test]
    fn records_of_16640_bytes_are_framed_and_16641_refused() {
        let mut deframer = Deframer::new();
        let mut wire = vec![23, 3, 3, 0x41, 0x00];
        wire.resize(5 + 16_640, 0);
        deframer.push(&wire);
        assert_eq!(
            deframer
                .next_record()
                .expect("16,640 bytes")
                .map(|r| r.fragment.len()),
            Some(16_640)
        );
        let mut deframer = Deframer::new();
        deframer.push(&[23, 3, 3, 0x41, 0x01]);
        assert_eq!(deframer.next_record().err(), Some(Error::RecordOverflow));
    }

    /// The wipe reaches every byte of the allocation, the spare capacity
    /// past the length included, without moving it.
    #[test]
    fn a_wipe_zeroes_the_whole_allocation_in_place() {
        let mut buffer = vec![0xa5u8; 64];
        buffer.truncate(40);
        let (at, capacity) = (buffer.as_ptr(), buffer.capacity());
        super::zero_allocation(&mut buffer);
        assert_eq!(
            (buffer.as_ptr(), buffer.capacity(), buffer.len()),
            (at, capacity, capacity)
        );
        assert!(buffer.iter().all(|&byte| byte == 0), "{buffer:?}");
        buffer.fill(0xa5);
        super::wipe(&mut buffer);
        assert_eq!(
            (buffer.as_ptr(), buffer.capacity(), buffer.len()),
            (at, capacity, 0)
        );
    }

    #[test]
    fn append_wiping_keeps_only_the_unread_bytes() {
        let mut buffer = Vec::with_capacity(8);
        let mut start = 0;
        super::append_wiping(&mut buffer, &mut start, b"abcdef");
        start = 4;
        super::append_wiping(&mut buffer, &mut start, b"gh");
        assert_eq!((buffer.as_slice(), start), (&b"efgh"[..], 0));
        start = 1;
        super::append_wiping(&mut buffer, &mut start, b"ijklmnopqrstuvwxyz");
        assert_eq!(buffer, b"fghijklmnopqrstuvwxyz");
    }

    /// A plaintext handshake record holding `content`.
    fn handshake_record(content: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(content.len() as u16).to_be_bytes());
        record.extend_from_slice(content);
        record
    }

    #[test]
    fn a_change_cipher_spec_inside_a_handshake_message_is_refused() {
        let message = [1, 0, 0, 6, 1, 2, 3, 4, 5, 6];
        let mut reader = super::MessageReader::new(1 << 16);
        reader.allow_change_cipher_spec(true);
        reader.push(&handshake_record(&message[..6]));
        reader.push(&change_cipher_spec());
        reader.push(&handshake_record(&message[6..]));
        let error = reader.next_received().err();
        assert_eq!(error, Some(Error::IncompleteHandshakeMessage));
        assert_eq!(error.map(|e| e.alert().code()), Some(10));
    }

    #[test]
    fn a_change_cipher_spec_between_messages_is_dropped() {
        let message = [1, 0, 0, 2, 7, 7];
        let mut reader = super::MessageReader::new(1 << 16);
        reader.allow_change_cipher_spec(true);
        reader.push(&handshake_record(&message));
        reader.push(&change_cipher_spec());
        reader.push(&handshake_record(&message));
        for _ in 0..2 {
            let Ok(Some(super::Received::Handshake(read))) = reader.next_received() else {
                panic!("a message");
            };
            assert_eq!(read.encoded, message);
        }
        assert_eq!(reader.next_received(), Ok(None));
    }

    #[test]
    fn an_alert_inside_a_handshake_message_is_refused() {
        let mut reader = super::MessageReader::new(1 << 16);
        reader.push(&handshake_record(&[1, 0, 0, 6, 1]));
        reader.push(&[21, 3, 3, 0, 2, 2, 40]);
        assert_eq!(
            reader.next_received().err(),
            Some(Error::IncompleteHandshakeMessage)
        );
    }

    #[test]
    fn a_key_change_inside_a_handshake_message_is_refused() {
        let mut reader = super::MessageReader::new(1 << 16);
        reader.push(&handshake_record(&[2, 0, 0, 6, 1]));
        assert_eq!(reader.next_received(), Ok(None));
        assert_eq!(
            reader.set_opener(Opener::new(keys())),
            Err(Error::IncompleteHandshakeMessage)
        );
    }

    #[test]
    fn an_oversized_client_hello_is_illegal_parameter_at_its_header() {
        let mut reader = super::MessageReader::new(1 << 16);
        reader.push(&handshake_record(&[1, 0x01, 0x00, 0x01]));
        let error = reader.next_received().err();
        assert_eq!(error, Some(Error::HandshakeMessageTooLarge));
        assert_eq!(error.map(|e| e.alert().code()), Some(47));
    }

    #[test]
    fn an_over_long_record_is_record_overflow_at_its_header() {
        let mut reader = RecordReader::new();
        reader.set_opener(Opener::new(keys()));
        reader.push(&[23, 3, 3, 0x41, 0x01]);
        let error = reader.next_plaintext().err();
        assert_eq!(error, Some(Error::RecordOverflow));
        assert_eq!(error.map(|e| e.alert().code()), Some(22));
        // In the clear, application data is TLSPlaintext: 2^14 at most.
        let mut reader = RecordReader::new();
        reader.push(&[23, 3, 3, 0x40, 0x01]);
        assert_eq!(reader.next_plaintext().err(), Some(Error::RecordOverflow));
        let mut reader = RecordReader::new();
        reader.push(&[23, 3, 3, 0x40, 0x00]);
        assert!(
            matches!(reader.next_plaintext(), Ok(None)),
            "waits for 2^14 bytes"
        );
    }
}
