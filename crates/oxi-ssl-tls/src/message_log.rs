//! The message callback: every record header, inner content type, and
//! handshake, alert, and `change_cipher_spec` message a connection sends or
//! receives, as OpenSSL's message callback reports them
//! (SSL_CTX_set_msg_callback(3)), in its order and with the version it
//! reports.
//!
//! For each record, the callback sees the five header bytes, then for a
//! protected TLS 1.3 record its one-byte inner content type, then each
//! message the record completes. A message that spans records comes after
//! the header of each record it spans; a record that ends several messages
//! is followed by each of them. Application data has no message of its
//! own. The order and the versions below were found by running both
//! oracles' `s_client -msg` and `s_server -msg` (docs/research/tls13-oracle.md).
//!
//! What a sender reports is the records it wrote. The library seals every
//! TLS 1.3 handshake message queued under one key into as few records as
//! fit, where OpenSSL seals one message per record, so the library's own
//! sequence can hold fewer headers than OpenSSL's; the peer, the library or
//! OpenSSL, reports the same records, headers, and messages it received.

use alloc::vec::Vec;

use zeroize::Zeroize;

/// Whether a connection sent or received what it reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Written to the peer (OpenSSL's `write_p` 1).
    Sent,
    /// Read from the peer (`write_p` 0).
    Received,
}

/// What one report is, by OpenSSL's content types.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    /// The five bytes of a record header (`SSL3_RT_HEADER`).
    RecordHeader,
    /// The one-byte inner content type of a protected TLS 1.3 record
    /// (`SSL3_RT_INNER_CONTENT_TYPE`).
    InnerContentType,
    /// A `change_cipher_spec` message: the byte 1.
    ChangeCipherSpec,
    /// An alert: its level and description bytes.
    Alert,
    /// A whole handshake message, its four-byte header included.
    Handshake,
}

/// One report to a [`MessageCallback`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    /// Sent or received.
    pub direction: Direction,
    /// The version as OpenSSL reports it, as a wire code:
    ///
    /// - for a record header, the header's legacy version (0x0301 for a
    ///   client's first ClientHello, 0x0303 otherwise, or whatever a peer
    ///   sent);
    /// - for an inner content type, 0x0303 when sent and 0x0304 when
    ///   received;
    /// - for a message, the version the connection has settled on; before
    ///   that, on a client its highest version, and on a server 0x0304,
    ///   or, once it has read a ClientHello it cannot agree a version
    ///   with, that ClientHello's `legacy_version`.
    pub version: u16,
    /// What the bytes are.
    pub kind: MessageKind,
    /// The bytes: a record header, an inner content type, or a whole
    /// message, as they went over the wire before protection or after it
    /// was removed.
    pub bytes: &'a [u8],
}

/// Receives each record header, inner content type, and message of each
/// connection, as `SSL_CTX_set_msg_callback` does, for a tool that shows
/// the protocol, such as `s_client -msg`.
///
/// The callback runs inside the connection's calls, before the call
/// returns: a received message before the connection acts on it, and a
/// sent record once it is sealed. Handshake messages hold nothing secret
/// beyond what the peer sees, but they are the decrypted handshake: a
/// callback that keeps them keeps the parties' certificates, names, and
/// tickets.
pub trait MessageCallback: Send + Sync {
    /// Reports one record header, inner content type, or message.
    fn message(&self, message: &Message<'_>);
}

/// The version of a report: fixed when it was logged, or the version
/// of messages at the time it is reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    Fixed(u16),
    OfMessages,
}

struct Entry {
    direction: Direction,
    kind: MessageKind,
    version: Version,
    /// Where the bytes end in the log's buffer.
    end: usize,
}

/// Reports waiting for the connection to pass them to its callback, in
/// the order they happened. The record layer logs them where it seals and
/// opens records, and the connection reports them between steps of the
/// handshake, when the version of messages is known.
#[derive(Default)]
pub(crate) struct MessageLog {
    entries: Vec<Entry>,
    bytes: Vec<u8>,
}

impl MessageLog {
    /// Logs a record header.
    pub(crate) fn header(&mut self, direction: Direction, header: &[u8]) {
        let version = match header {
            [_, high, low, ..] => u16::from_be_bytes([*high, *low]),
            _ => 0,
        };
        self.push(
            direction,
            MessageKind::RecordHeader,
            Version::Fixed(version),
            header,
        );
    }

    /// Logs the inner content type of a protected TLS 1.3 record.
    pub(crate) fn inner_content_type(&mut self, direction: Direction, content_type: u8) {
        let version = match direction {
            Direction::Sent => 0x0303,
            Direction::Received => 0x0304,
        };
        self.push(
            direction,
            MessageKind::InnerContentType,
            Version::Fixed(version),
            &[content_type],
        );
    }

    /// Logs a message, reported under the version of messages.
    pub(crate) fn message(&mut self, direction: Direction, kind: MessageKind, bytes: &[u8]) {
        self.push(direction, kind, Version::OfMessages, bytes);
    }

    fn push(&mut self, direction: Direction, kind: MessageKind, version: Version, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        self.entries.push(Entry {
            direction,
            kind,
            version,
            end: self.bytes.len(),
        });
    }

    /// Passes every logged report to `callback`, messages under
    /// `message_version`, and empties the log, wiping its bytes.
    pub(crate) fn report(&mut self, message_version: u16, callback: &dyn MessageCallback) {
        let mut start = 0;
        for entry in &self.entries {
            let version = match entry.version {
                Version::Fixed(version) => version,
                Version::OfMessages => message_version,
            };
            callback.message(&Message {
                direction: entry.direction,
                version,
                kind: entry.kind,
                bytes: &self.bytes[start..entry.end],
            });
            start = entry.end;
        }
        self.entries.clear();
        self.bytes.zeroize();
    }
}

impl Drop for MessageLog {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// The ends of the whole handshake messages in `queue`, which holds
/// messages one after another, each with its four-byte header.
pub(crate) fn message_ends(queue: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut at = 0;
    core::iter::from_fn(move || {
        let header = queue.get(at..at + 4)?;
        let len =
            usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
        let end = at + 4 + len;
        (end <= queue.len()).then(|| {
            at = end;
            end
        })
    })
}
