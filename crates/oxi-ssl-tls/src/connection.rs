//! The sans-I/O connection (ADR 0009): bytes from the peer go in through
//! [`Connection::receive`], bytes for the peer come out of
//! [`Connection::take_output`], and application data goes in through
//! [`Connection::send`] and out through [`Connection::read`].
//!
//! The handshake itself is the client's or the server's state machine
//! (`client` and `server` for TLS 1.3, `tls12::client` and `tls12::server`
//! for TLS 1.2, which the TLS 1.3 ones hand over to when TLS 1.2 is
//! negotiated), whose states are types. This module owns what both roles
//! share: the record layer on each side, the transcript of received
//! messages, key changes, TLS 1.2's `change_cipher_spec`, alerts, 0-RTT
//! data, and, after the handshake, KeyUpdate, NewSessionTicket,
//! post-handshake authentication, the refusal of TLS 1.2 renegotiation,
//! close_notify, and the exporters.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_pkcs::PublicKey;
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::Certificate;

use crate::config::{BoxedRng, ClientAuth, Padding};
use crate::deframer::{MessageReader, Received, append_wiping, wipe};
use crate::extension::{PskModes, SIGNATURE_ALGORITHMS, read_scheme_list};
use crate::message::{
    CertificateMessage, CertificateRequest, KeyUpdateRequest, NewSessionTicket, decode_key_update,
    encode_certificate, encode_certificate_request, encode_certificate_verify, encode_finished,
    encode_key_update, kind,
};
use crate::message_log::{
    Direction, Message, MessageCallback, MessageKind, MessageLog, message_ends,
};
use crate::record::{HEADER_LEN, LEGACY_VERSION};
use crate::resumption::{MAX_TICKET_LIFETIME, SESSION_ID_LEN, Ticket};
use crate::signature::{Signer, certificate_verify_content};
use crate::tls12::record::{Opener12, Sealer12};
use crate::tls12::{self, Traffic12};
use crate::{
    Alert, AlertDescription, AlertLevel, CipherSuite, ClientConfig, ContentType, Error,
    ExporterSecret, KeyLog, MAX_PLAINTEXT_LEN, NamedGroup, Opener, ResumptionSecret, SealStatus,
    Sealer, ServerConfig, SignatureScheme, TrafficKeys, TrafficSecret, Transcript, UnixTime,
    client, server, write_plaintext,
};
use crate::{ProtocolVersion, Tls12CipherSuite};

/// The longest handshake message accepted: room for a Certificate holding
/// a chain of SLH-DSA-SHA2-256f certificates, at about 50 KB each.
const MAX_HANDSHAKE_MESSAGE_LEN: usize = 1 << 18;

/// The most warning alerts passed over in a row: TLS 1.2's warnings and
/// user_canceled in either version. Both oracles pass over four and end
/// the connection at the fifth with unexpected_message ("too many warn
/// alerts"), as client and as server.
const MAX_WARNINGS: u8 = 4;

/// The last write epoch a sender may reach (§4.7.3): 2^48 − 1. Application
/// data starts at epoch 3.
const MAX_WRITE_EPOCH: u64 = (1 << 48) - 1;

/// What became of 0-RTT data (RFC 9846 §2.3, §4.3.10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EarlyData {
    /// None was offered.
    #[default]
    NotOffered,
    /// The client offered it, and the server has not answered yet.
    Offered,
    /// The server took it.
    Accepted,
    /// The server refused it: none of the 0-RTT data the client sent was
    /// delivered, and the client may send it again as ordinary data once
    /// the handshake is done, if that is safe.
    Rejected,
}

/// What a connection has agreed with its peer so far.
#[derive(Default)]
pub(crate) struct Session {
    pub(crate) client_random: [u8; 32],
    pub(crate) suite: Option<CipherSuite>,
    pub(crate) group: Option<NamedGroup>,
    pub(crate) local_scheme: Option<SignatureScheme>,
    pub(crate) peer_scheme: Option<SignatureScheme>,
    /// The peer's chain, end-entity first, shared with every ticket and
    /// TLS 1.2 session made from this connection.
    pub(crate) peer_certificates: Arc<[Certificate]>,
    /// On a client that asked, the OCSP responses the server stapled: one
    /// entry per certificate of a TLS 1.3 chain, the end-entity's alone in
    /// TLS 1.2.
    pub(crate) ocsp_responses: Vec<Option<Vec<u8>>>,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) server_name: Option<String>,
    /// On a client of TLS 1.3, whether the server acknowledged its
    /// `server_name` in the EncryptedExtensions (RFC 6066 §3).
    pub(crate) server_name_acknowledged: bool,
    /// On a client of TLS 1.3, whether it has read the server's
    /// EncryptedExtensions.
    pub(crate) encrypted_extensions_read: bool,
    pub(crate) hello_retried: bool,
    /// Whether the handshake resumed a session with a ticket's PSK.
    pub(crate) resumed: bool,
    pub(crate) early_data: EarlyData,
    /// On a client, whether it may still send 0-RTT data; on a server,
    /// whether it takes 0-RTT records.
    pub(crate) early_open: bool,
    /// The 0-RTT bytes this side may still send (client) or take
    /// (server).
    pub(crate) early_data_left: usize,
    /// The 0-RTT bytes the client sent.
    pub(crate) early_data_sent: usize,
    pub(crate) early_exporter: Option<ExporterSecret>,
    /// On a server, the modes of the client's `psk_key_exchange_modes`,
    /// which decide whether it gets tickets.
    pub(crate) psk_modes: PskModes,
    /// On a server, whether the client sent `post_handshake_auth`.
    pub(crate) post_handshake_auth: bool,
    /// On a client, the `record_size_limit` the server sent, which its
    /// tickets keep for 0-RTT records.
    pub(crate) peer_record_size_limit: Option<u16>,
    /// The group of the full handshake this session goes back to: the
    /// one it ran, or the one of the session it resumed.
    pub(crate) origin_group: Option<NamedGroup>,
    /// The version, once the server has chosen it.
    pub(crate) version: Option<ProtocolVersion>,
    /// The TLS 1.2 suite, once the server has chosen it.
    pub(crate) tls12_suite: Option<Tls12CipherSuite>,
    /// Whether a TLS 1.2 handshake uses the extended master secret (RFC
    /// 7627).
    pub(crate) extended_master_secret: bool,
    /// Whether a TLS 1.2 CBC suite runs encrypt-then-MAC (RFC 7366).
    pub(crate) encrypt_then_mac: bool,
    /// The PSK identity of a TLS 1.2 pre-shared-key suite: the one the
    /// client sent, or the one of the session resumed.
    pub(crate) psk_identity: Option<Vec<u8>>,
    /// On a client, the signature schemes of the last CertificateRequest
    /// the server sent, as code points in its order.
    pub(crate) requested_schemes: Option<Vec<u16>>,
    /// On a client of TLS 1.2, the certificate types of the server's
    /// CertificateRequest.
    pub(crate) requested_certificate_types: Option<Vec<u8>>,
    /// The certificate authorities the peer named, as DER: on a client,
    /// the server's CertificateRequest's; on a server, the TLS 1.3
    /// ClientHello's.
    pub(crate) requested_authorities: Option<Vec<Vec<u8>>>,
    /// On a server, the ID of the session it last kept in its session
    /// cache, under a TLS 1.2 session ID or a stateful ticket, which it
    /// drops if the connection fails, as OpenSSL's server drops the
    /// session of a connection that ends on a fatal alert.
    pub(crate) cached_id: Option<[u8; SESSION_ID_LEN]>,
}

/// The record version of a client's first ClientHello (§5.1). Every other
/// record carries [`LEGACY_VERSION`].
const FIRST_CLIENT_HELLO_VERSION: u16 = 0x0301;

/// The sealer of a [`RecordWriter`]: TLS 1.3's or TLS 1.2's.
enum WriteSealer {
    Tls13(Sealer),
    Tls12(Sealer12),
}

impl WriteSealer {
    /// Whether records carry an inner content type: TLS 1.3's do.
    fn has_inner_type(&self) -> bool {
        matches!(self, Self::Tls13(_))
    }

    /// Seals `content`; a TLS 1.3 record's `TLSInnerPlaintext` is padded
    /// with zeros to a multiple of `block`, though never past `most`
    /// bytes.
    fn seal(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        (block, most): (usize, usize),
        out: &mut Vec<u8>,
    ) -> Result<SealStatus, Error> {
        match self {
            Self::Tls13(sealer) => {
                let inner = content.len() + 1;
                let padded = if block > 1 {
                    inner.div_ceil(block).saturating_mul(block).min(most)
                } else {
                    inner
                };
                sealer.seal(content_type, content, padded.saturating_sub(inner), out)
            }
            Self::Tls12(sealer) => sealer
                .seal(content_type, content, out)
                .map(|()| SealStatus::Sealed),
        }
    }
}

/// The write side of the record layer: handshake messages wait in
/// `pending` until the key they go under changes or the flight ends, then
/// are sealed into records of at most 2^14 bytes.
#[derive(Default)]
pub(crate) struct RecordWriter {
    sealer: Option<WriteSealer>,
    pending: Vec<u8>,
    out: Vec<u8>,
    change_cipher_spec_sent: bool,
    /// The most content in one protected record, when the peer's
    /// `record_size_limit` sets it below 2^14 (RFC 8449).
    max_content: Option<usize>,
    /// The most content in any record, when the configuration's
    /// `max_send_fragment` sets it below 2^14.
    send_limit: Option<usize>,
    /// The most content in any record once a `max_fragment_length` is
    /// agreed (RFC 6066 §4).
    fragment_limit: Option<usize>,
    padding: Padding,
    /// What was written, for the message callback.
    log: Option<MessageLog>,
}

impl RecordWriter {
    /// A writer that logs what it writes for the message callback when
    /// `observed`.
    pub(crate) fn observed(observed: bool) -> Self {
        Self {
            log: observed.then(MessageLog::default),
            ..Self::default()
        }
    }

    /// Writes a client's first ClientHello in the clear.
    pub(crate) fn first_client_hello(&mut self, message: &[u8]) -> Result<(), Error> {
        self.plaintext(FIRST_CLIENT_HELLO_VERSION, message)
    }

    /// Writes any other handshake message that goes in the clear: a
    /// second ClientHello, a ServerHello, or a HelloRetryRequest.
    pub(crate) fn plaintext_handshake(&mut self, message: &[u8]) -> Result<(), Error> {
        self.plaintext(LEGACY_VERSION, message)
    }

    /// Holds every record from now on to `send_limit` bytes of content,
    /// and pads TLS 1.3's protected records as `padding` says.
    pub(crate) fn configure(&mut self, (send_limit, padding): (usize, Padding)) {
        self.send_limit = Some(send_limit.clamp(1, MAX_PLAINTEXT_LEN));
        self.padding = padding;
    }

    /// Holds every record from now on to `limit` bytes of content, the
    /// `max_fragment_length` both sides agreed (RFC 6066 §4).
    pub(crate) fn set_fragment_limit(&mut self, limit: usize) {
        self.fragment_limit = Some(limit.clamp(1, MAX_PLAINTEXT_LEN));
    }

    fn plaintext(&mut self, version: u16, message: &[u8]) -> Result<(), Error> {
        self.flush()?;
        for fragment in message.chunks(self.max_plaintext()) {
            let start = self.out.len();
            write_plaintext(ContentType::Handshake, version, fragment, &mut self.out)?;
            self.log_record(start, None);
        }
        self.log_message(MessageKind::Handshake, message);
        Ok(())
    }

    /// Logs the header of the record written at `start` of the output,
    /// and its inner content type if it has one.
    fn log_record(&mut self, start: usize, inner_type: Option<ContentType>) {
        if let Some(log) = &mut self.log {
            log.header(Direction::Sent, &self.out[start..start + HEADER_LEN]);
            if let Some(inner_type) = inner_type {
                log.inner_type(Direction::Sent, inner_type.code());
            }
        }
    }

    fn log_message(&mut self, kind: MessageKind, bytes: &[u8]) {
        if let Some(log) = &mut self.log {
            log.message(Direction::Sent, kind, bytes);
        }
    }

    /// Writes a `change_cipher_spec` record in the clear.
    fn write_change_cipher_spec(&mut self) -> Result<(), Error> {
        let start = self.out.len();
        write_plaintext(
            ContentType::ChangeCipherSpec,
            LEGACY_VERSION,
            &[1],
            &mut self.out,
        )?;
        self.log_record(start, None);
        self.log_message(MessageKind::ChangeCipherSpec, &[1]);
        Ok(())
    }

    /// Writes TLS 1.2's `change_cipher_spec` (RFC 5246 §7.1) in the clear,
    /// after what is queued, and protects every record from now on with
    /// `sealer`.
    pub(crate) fn change_cipher_spec12(&mut self, sealer: Sealer12) -> Result<(), Error> {
        self.flush()?;
        if self.change_cipher_spec_sent || self.sealer.is_some() {
            return Err(Error::InvalidRecord);
        }
        self.change_cipher_spec_sent = true;
        self.write_change_cipher_spec()?;
        self.sealer = Some(WriteSealer::Tls12(sealer));
        Ok(())
    }

    /// Writes the compatibility `change_cipher_spec` record (Appendix
    /// E.4), once per connection.
    pub(crate) fn change_cipher_spec(&mut self) -> Result<(), Error> {
        if self.change_cipher_spec_sent {
            return Ok(());
        }
        self.flush()?;
        self.change_cipher_spec_sent = true;
        self.write_change_cipher_spec()
    }

    /// Queues a handshake message under the current write key.
    pub(crate) fn handshake(&mut self, message: &[u8]) {
        self.pending.extend_from_slice(message);
    }

    /// Holds every protected record from now on to a `TLSInnerPlaintext`
    /// of at most `limit` bytes, the peer's `record_size_limit` (RFC 8449
    /// §4): `limit` − 1 bytes of content, with no padding. `None` lifts the
    /// limit.
    pub(crate) fn set_record_limit(&mut self, limit: Option<usize>) {
        self.max_content = limit.map(|limit| limit.saturating_sub(1).clamp(1, MAX_PLAINTEXT_LEN));
    }

    /// The most content one record carries, in the clear.
    fn max_plaintext(&self) -> usize {
        [self.send_limit, self.fragment_limit]
            .into_iter()
            .flatten()
            .fold(MAX_PLAINTEXT_LEN, usize::min)
    }

    /// The most content one protected record carries.
    pub(crate) fn max_content(&self) -> usize {
        self.max_content
            .unwrap_or(MAX_PLAINTEXT_LEN)
            .min(self.max_plaintext())
    }

    /// The padding block for records of `content_type`, and the longest
    /// `TLSInnerPlaintext` the padding may reach.
    fn pad(&self, content_type: ContentType) -> (usize, usize) {
        let block = if content_type == ContentType::ApplicationData {
            self.padding.application
        } else {
            self.padding.handshake
        };
        (usize::from(block), self.max_content() + 1)
    }

    /// Drops the write key: after a HelloRetryRequest, a client's 0-RTT
    /// key protects nothing more.
    pub(crate) fn clear_keys(&mut self) {
        self.sealer = None;
    }

    /// Seals every queued handshake message, into as few records as they
    /// fit: a record holds the end of one message and the start of the
    /// next. With a log, each record is logged, then each message it ends.
    pub(crate) fn flush(&mut self) -> Result<(), Error> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let mut pending = core::mem::take(&mut self.pending);
        let sealed = self.seal_queue(&pending);
        wipe(&mut pending);
        sealed
    }

    fn seal_queue(&mut self, queue: &[u8]) -> Result<(), Error> {
        let max_content = self.max_content();
        let pad = self.pad(ContentType::Handshake);
        let sealer = self.sealer.as_mut().ok_or(Error::InvalidRecord)?;
        let inner_type = sealer.has_inner_type().then_some(ContentType::Handshake);
        let mut ends = message_ends(queue).peekable();
        let (mut sealed_to, mut message_start) = (0, 0);
        for fragment in queue.chunks(max_content) {
            let start = self.out.len();
            sealer
                .seal(ContentType::Handshake, fragment, pad, &mut self.out)
                .map(drop)?;
            sealed_to += fragment.len();
            if let Some(log) = &mut self.log {
                log.header(Direction::Sent, &self.out[start..start + HEADER_LEN]);
                if let Some(inner_type) = inner_type {
                    log.inner_type(Direction::Sent, inner_type.code());
                }
                while let Some(end) = ends.next_if(|&end| end <= sealed_to) {
                    log.message(
                        Direction::Sent,
                        MessageKind::Handshake,
                        &queue[message_start..end],
                    );
                    message_start = end;
                }
            }
        }
        Ok(())
    }

    /// Seals what is queued under the old key, then protects every record
    /// from now on with the keys of `secret`.
    pub(crate) fn set_keys(&mut self, secret: &TrafficSecret) -> Result<(), Error> {
        self.flush()?;
        self.sealer = Some(WriteSealer::Tls13(Sealer::new(secret.traffic_keys()?)));
        Ok(())
    }

    pub(crate) fn application_data(&mut self, data: &[u8]) -> Result<SealStatus, Error> {
        let pad = self.pad(ContentType::ApplicationData);
        let sealer = self.sealer.as_mut().ok_or(Error::HandshakeIncomplete)?;
        let inner_type = sealer
            .has_inner_type()
            .then_some(ContentType::ApplicationData);
        let start = self.out.len();
        let status = sealer.seal(ContentType::ApplicationData, data, pad, &mut self.out)?;
        self.log_record(start, inner_type);
        Ok(status)
    }

    /// Writes an alert, protected once a write key is in place.
    pub(crate) fn alert(&mut self, alert: Alert) -> Result<(), Error> {
        let bytes = alert.encode();
        let start = self.out.len();
        let pad = self.pad(ContentType::Alert);
        let inner_type = match &mut self.sealer {
            Some(sealer) => {
                sealer
                    .seal(ContentType::Alert, &bytes, pad, &mut self.out)
                    .map(drop)?;
                sealer.has_inner_type().then_some(ContentType::Alert)
            }
            None => {
                write_plaintext(ContentType::Alert, LEGACY_VERSION, &bytes, &mut self.out)?;
                None
            }
        };
        self.log_record(start, inner_type);
        self.log_message(MessageKind::Alert, &bytes);
        Ok(())
    }
}

/// What a handshake state may touch while it handles a message.
pub(crate) struct Context<'a> {
    pub(crate) rng: &'a mut dyn Rng,
    pub(crate) out: &'a mut RecordWriter,
    pub(crate) session: &'a mut Session,
    pub(crate) key_log: Option<&'a dyn KeyLog>,
    pub(crate) now: UnixTime,
    /// The keys the peer's next records come under, set by a state that
    /// changes them; the connection installs them once the message ends
    /// its record.
    pub(crate) read_key: Option<TrafficKeys>,
    /// The `record_size_limit` this side sent, once the peer agreed to it:
    /// its protected records are held to it from the next one on.
    pub(crate) read_limit: Option<usize>,
    /// The `max_fragment_length` both sides agreed (RFC 6066 §4): the
    /// peer's records are held to it from the next one on.
    pub(crate) read_fragment_limit: Option<usize>,
    /// How a server drops 0-RTT records it refused.
    pub(crate) early_skip: EarlySkip,
    /// The TLS 1.2 opener the peer's records come under from now on, set
    /// at its `change_cipher_spec`.
    pub(crate) read_key12: Option<Opener12>,
}

/// How a server drops the 0-RTT records it refused (§4.3.10), each
/// counted as its length less a 16-byte tag, up to a budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum EarlySkip {
    #[default]
    None,
    /// After a HelloRetryRequest: every protected record before the second
    /// ClientHello.
    AfterRetry(usize),
    /// After a ServerHello: every record the handshake key fails to open,
    /// until one opens.
    Trial(usize),
}

impl Context<'_> {
    /// Logs one secret under its NSS key log label.
    pub(crate) fn log(&self, label: &str, secret: &[u8]) {
        if let Some(key_log) = self.key_log {
            key_log.log(label, &self.session.client_random, secret);
        }
    }

    /// Logs an RSA-encrypted pre-master secret under the first eight bytes
    /// of `encrypted`, its encryption.
    pub(crate) fn log_rsa(&self, encrypted: &[u8], premaster: &[u8]) {
        if let (Some(key_log), Some(prefix)) = (self.key_log, encrypted.first_chunk::<8>()) {
            key_log.log_rsa(prefix, premaster);
        }
    }
}

/// The secrets a connection keeps after its handshake.
pub(crate) struct Traffic {
    pub(crate) read: TrafficSecret,
    pub(crate) write: TrafficSecret,
    pub(crate) exporter: ExporterSecret,
    /// The resumption secret, while tickets may still come (client) or
    /// go (server).
    pub(crate) resumption: Option<ResumptionSecret>,
    /// The handshake's transcript through the client's Finished, while
    /// post-handshake authentication may still happen (§4.5).
    pub(crate) transcript: Option<Transcript>,
    /// The nonce of the next ticket a server sends: a counter, unique on
    /// the connection (§4.7.1).
    pub(crate) next_ticket: u64,
}

/// A server's request for a client certificate after the handshake, and
/// how far the client's answer has come (§4.7.2).
struct PendingAuth {
    context: Vec<u8>,
    /// The handshake's transcript, the CertificateRequest, and the
    /// client's messages so far.
    transcript: Transcript,
    stage: AuthStage,
}

enum AuthStage {
    Certificate,
    CertificateVerify {
        chain: Vec<Certificate>,
        key: Box<PublicKey>,
    },
    Finished {
        chain: Vec<Certificate>,
        scheme: Option<SignatureScheme>,
    },
}

/// Where the connection is.
pub(crate) enum Phase {
    Client(client::State),
    Server(server::State),
    Connected(Box<Traffic>),
    Client12(tls12::client::State),
    Server12(tls12::server::State),
    Connected12(Box<Traffic12>),
    Failed(Error),
}

impl Phase {
    fn handle(
        self,
        msg_type: u8,
        body: &[u8],
        encoded: &[u8],
        cx: &mut Context<'_>,
    ) -> Result<Self, Error> {
        match self {
            Self::Client(state) => state.handle(msg_type, body, encoded, cx),
            Self::Server(state) => state.handle(msg_type, body, encoded, cx),
            Self::Client12(state) => state.handle(msg_type, body, encoded, cx),
            Self::Server12(state) => state.handle(msg_type, body, encoded, cx),
            Self::Connected(_) | Self::Connected12(_) | Self::Failed(_) => {
                Err(Error::UnexpectedMessage)
            }
        }
    }

    /// A TLS 1.2 `change_cipher_spec`: only a state that waits for one
    /// takes it.
    fn change_cipher_spec(self, cx: &mut Context<'_>) -> Result<Self, Error> {
        match self {
            Self::Client12(state) => state.change_cipher_spec(cx),
            Self::Server12(state) => state.change_cipher_spec(cx),
            _ => Err(Error::UnexpectedMessage),
        }
    }
}

enum Role {
    Client(Arc<ClientConfig>),
    Server(Arc<ServerConfig>),
}

impl Role {
    fn key_log(&self) -> Option<&dyn KeyLog> {
        match self {
            Self::Client(config) => config.key_log(),
            Self::Server(config) => config.key_log(),
        }
    }

    /// The key log label of a later generation of this side's traffic
    /// secret (`written`) or of the peer's, as OpenSSL writes it.
    fn update_label(&self, written: bool) -> &'static str {
        if matches!(self, Self::Client(_)) == written {
            "CLIENT_TRAFFIC_SECRET_N"
        } else {
            "SERVER_TRAFFIC_SECRET_N"
        }
    }

    fn log(&self, session: &Session, label: &str, secret: &[u8]) {
        if let Some(key_log) = self.key_log() {
            key_log.log(label, &session.client_random, secret);
        }
    }

    fn message_callback(&self) -> Option<&dyn MessageCallback> {
        match self {
            Self::Client(config) => config.message_callback(),
            Self::Server(config) => config.message_callback(),
        }
    }

    /// The version the message callback reports messages under, as
    /// OpenSSL does: the version settled on; before that, a client's
    /// highest, and a server's 0x0304, or the `legacy_version` of a
    /// ClientHello it could not agree a version with (`hello_version`).
    fn message_version(&self, session: &Session, hello_version: Option<u16>) -> u16 {
        match (session.version, self) {
            (Some(version), _) => version.code(),
            (None, Self::Client(config)) => config.highest_version().code(),
            (None, Self::Server(_)) => hello_version.unwrap_or(ProtocolVersion::Tls13.code()),
        }
    }
}

/// One TLS 1.3 or TLS 1.2 connection, client or server, with no I/O of
/// its own.
///
/// Drive it in a loop: hand it what the transport received with
/// [`receive`](Connection::receive), send what
/// [`take_output`](Connection::take_output) returns, and repeat until
/// [`is_handshaking`](Connection::is_handshaking) is false. A client
/// writes its ClientHello as soon as it is made. After the handshake,
/// [`send`](Connection::send) seals application data and
/// [`read`](Connection::read) returns what the peer sent.
///
/// The connection holds the application data it received until `read`
/// takes it, and the bytes for the peer until `take_output` takes them.
/// Neither buffer has a cap: a caller that keeps handing in bytes without
/// calling `read` and `take_output` grows them without bound. `Stream`
/// sends the output after every call, and reads from its transport only
/// once the data received before is read. A server's 0-RTT data waits
/// apart, for [`read_early_data`](Connection::read_early_data), and is
/// capped by its `max_early_data`.
///
/// On any error the connection writes the alert the error names
/// ([`Error::alert`]) to its output, unless the peer sent one, and every
/// later call returns the same error. The calls that a caller can make at
/// the wrong time ([`send_early_data`](Connection::send_early_data),
/// [`request_client_certificate`](Connection::request_client_certificate))
/// return their error without ending the connection.
pub struct Connection {
    role: Role,
    phase: Phase,
    rng: BoxedRng,
    reader: MessageReader,
    writer: RecordWriter,
    session: Session,
    received: Vec<u8>,
    /// How much of `received` has been read.
    received_start: usize,
    /// A server's 0-RTT data, and how much of it has been read.
    received_early: Vec<u8>,
    received_early_start: usize,
    peer_closed: bool,
    local_closed: bool,
    /// Whether this side sent a KeyUpdate with `update_requested` that the
    /// peer has not answered yet.
    awaiting_key_update: bool,
    /// The TLS 1.2 warning alerts passed over since the last record of
    /// another type.
    warnings: u8,
    write_epoch: u64,
    /// A server's unanswered CertificateRequest after the handshake.
    pending_auth: Option<Box<PendingAuth>>,
    /// What was received, for the message callback.
    read_log: Option<MessageLog>,
    /// On a server, the `legacy_version` of the ClientHello it read.
    hello_version: Option<u16>,
}

impl Connection {
    fn new(role: Role, rng: BoxedRng, phase: Phase) -> Self {
        let observed = role.message_callback().is_some();
        Self {
            role,
            phase,
            rng,
            reader: MessageReader::new(MAX_HANDSHAKE_MESSAGE_LEN),
            writer: RecordWriter::observed(observed),
            session: Session::default(),
            received: Vec::new(),
            received_start: 0,
            received_early: Vec::new(),
            received_early_start: 0,
            peer_closed: false,
            local_closed: false,
            awaiting_key_update: false,
            warnings: 0,
            write_epoch: 3,
            pending_auth: None,
            read_log: observed.then(MessageLog::default),
            hello_version: None,
        }
    }

    /// A client connection, which writes its ClientHello at once. With a
    /// session store, it resumes with a ticket the store holds for its
    /// server name and that is still valid at `now`, the caller's clock,
    /// and offers 0-RTT data when the configuration and the ticket allow
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails.
    pub fn client(
        config: Arc<ClientConfig>,
        mut rng: BoxedRng,
        now: UnixTime,
    ) -> Result<Self, Error> {
        let mut writer = RecordWriter::observed(config.message_callback().is_some());
        writer.configure(config.writer_settings());
        let mut session = Session::default();
        let mut cx = Context {
            rng: &mut *rng,
            out: &mut writer,
            session: &mut session,
            key_log: config.key_log(),
            now,
            read_key: None,
            read_limit: None,
            read_fragment_limit: None,
            early_skip: EarlySkip::None,
            read_key12: None,
        };
        let state = client::start(Arc::clone(&config), &mut cx)?;
        let mut connection = Self::new(Role::Client(config), rng, Phase::Client(state));
        connection.writer = writer;
        connection.session = session;
        connection.reader.allow_change_cipher_spec(true);
        connection.report_sent();
        Ok(connection)
    }

    /// A server connection waiting for a ClientHello.
    pub fn server(config: Arc<ServerConfig>, rng: BoxedRng) -> Self {
        let phase = Phase::Server(server::start(Arc::clone(&config)));
        let settings = config.writer_settings();
        let mut connection = Self::new(Role::Server(config), rng, phase);
        connection.writer.configure(settings);
        connection.reader.allow_clear_alerts(true);
        connection
    }

    /// Takes bytes the peer sent, any number at a time, and handles every
    /// whole record among them. `now` is the caller's clock, which the
    /// certificate verifier receives and tickets are timed by.
    ///
    /// # Errors
    ///
    /// The error that ended the connection; its alert is in the output.
    pub fn receive(&mut self, bytes: &[u8], now: UnixTime) -> Result<(), Error> {
        if let Phase::Failed(error) = self.phase {
            return Err(error);
        }
        if self.peer_closed {
            return Ok(());
        }
        self.reader.push(bytes);
        let result = self.process(now);
        self.settle(result)
    }

    /// Tells the connection the transport has closed.
    ///
    /// # Errors
    ///
    /// [`Error::TruncatedRecord`] when the stream ended inside a record,
    /// and [`Error::ConnectionClosed`] when it ended without the peer's
    /// `close_notify`.
    pub fn end_of_input(&mut self) -> Result<(), Error> {
        if let Phase::Failed(error) = self.phase {
            return Err(error);
        }
        if self.peer_closed {
            return Ok(());
        }
        let error = match self.reader.finish() {
            Err(error) => error,
            Ok(()) => Error::ConnectionClosed,
        };
        self.phase = Phase::Failed(error);
        Err(error)
    }

    /// The bytes to send to the peer, which the connection no longer
    /// holds.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.writer.out)
    }

    /// Whether there are bytes to send.
    pub fn has_output(&self) -> bool {
        !self.writer.out.is_empty()
    }

    /// Whether the handshake is still going: neither finished nor failed.
    pub fn is_handshaking(&self) -> bool {
        matches!(
            self.phase,
            Phase::Client(_) | Phase::Server(_) | Phase::Client12(_) | Phase::Server12(_)
        )
    }

    /// Whether the handshake finished and the connection has not failed.
    pub fn is_connected(&self) -> bool {
        matches!(self.phase, Phase::Connected(_) | Phase::Connected12(_))
    }

    /// The error that ended the connection, if one did.
    pub fn error(&self) -> Option<Error> {
        match self.phase {
            Phase::Failed(error) => Some(error),
            _ => None,
        }
    }

    /// Seals `data` as application data records.
    ///
    /// # Errors
    ///
    /// [`Error::HandshakeIncomplete`] before the handshake finishes,
    /// [`Error::ConnectionClosed`] after [`close`](Connection::close), and
    /// the error that ended a failed connection.
    pub fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        self.check_writable()?;
        let result = self.seal_application_data(data);
        self.settle(result)
    }

    /// Seals as much of `data` as 0-RTT data as the ticket still allows,
    /// and returns how much: a client may send 0-RTT data from its
    /// ClientHello until it reads the server's Finished, or until the
    /// server refuses it (§4.3.10). [`early_data`](Connection::early_data)
    /// says, once the server has answered, whether the server took it.
    ///
    /// 0-RTT data has no forward secrecy and can be replayed (§2.3): send
    /// only what is safe to deliver twice.
    ///
    /// # Errors
    ///
    /// [`Error::EarlyDataUnavailable`] when the connection offered no
    /// 0-RTT data or can no longer send it; the connection goes on. The
    /// error that ended a failed connection.
    pub fn send_early_data(&mut self, data: &[u8]) -> Result<usize, Error> {
        if let Phase::Failed(error) = self.phase {
            return Err(error);
        }
        let open = matches!(self.role, Role::Client(_))
            && matches!(self.phase, Phase::Client(_))
            && self.session.early_open;
        if !open {
            return Err(Error::EarlyDataUnavailable);
        }
        let len = data.len().min(self.session.early_data_left);
        let result = data[..len]
            .chunks(self.writer.max_content())
            .try_for_each(|chunk| self.writer.application_data(chunk).map(drop));
        self.session.early_data_left -= len;
        self.session.early_data_sent += len;
        self.settle(result).map(|()| len)
    }

    /// Seals all of `data` as 0-RTT data or none of it, as OpenSSL's
    /// `SSL_write_early_data` does: data past what the ticket still allows
    /// is not sent, and the connection ends with an `internal_error` alert
    /// under the 0-RTT keys, as OpenSSL's client ends it. Otherwise as
    /// [`send_early_data`](Connection::send_early_data).
    ///
    /// # Errors
    ///
    /// As for [`send_early_data`](Connection::send_early_data), and
    /// [`Error::EarlyDataUnavailable`] for data past what the ticket
    /// allows, which ends the connection.
    pub fn send_whole_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        let open = matches!(self.phase, Phase::Client(_)) && self.session.early_open;
        if open && data.len() > self.session.early_data_left {
            return self.settle(Err(Error::EarlyDataUnavailable));
        }
        self.send_early_data(data).map(drop)
    }

    /// What became of 0-RTT data: whether the client offered it and the
    /// server took it.
    pub fn early_data(&self) -> EarlyData {
        self.session.early_data
    }

    /// Whether 0-RTT data is still open: on a client, whether it may still
    /// send it; on a server, whether it still takes it, from a ClientHello
    /// whose 0-RTT data it took until the client's EndOfEarlyData, a
    /// connection that failed in between included.
    pub fn early_data_open(&self) -> bool {
        self.session.early_open
    }

    /// How many bytes of 0-RTT data a client sent. When the server refused
    /// them ([`EarlyData::Rejected`]), none of them was delivered.
    pub fn early_data_sent(&self) -> usize {
        self.session.early_data_sent
    }

    /// Copies 0-RTT data the client sent into `buf`, on a server that took
    /// it, and returns how many bytes it copied: 0 when none is waiting.
    /// It comes before any data [`read`](Connection::read) returns, and it
    /// may be a replay (§8): act on it only if that is safe.
    pub fn read_early_data(&mut self, buf: &mut [u8]) -> usize {
        read_from(
            &mut self.received_early,
            &mut self.received_early_start,
            buf,
        )
    }

    /// Copies application data the peer sent into `buf`, and returns how
    /// many bytes it copied: 0 when none is waiting.
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        read_from(&mut self.received, &mut self.received_start, buf)
    }

    /// How many bytes of application data are waiting to be read.
    pub fn readable(&self) -> usize {
        self.received.len() - self.received_start
    }

    /// Sends a KeyUpdate and moves this side's records to the next
    /// generation of keys (§4.7.3). With `request_peer`, the peer is asked
    /// to update its keys too, unless an earlier request is unanswered.
    ///
    /// # Errors
    ///
    /// As for [`send`](Connection::send), and [`Error::KeyExhausted`] past
    /// the 2^48 − 1 epochs §4.7.3 allows. [`Error::KeyUpdateUnavailable`]
    /// on a TLS 1.2 connection, which has no KeyUpdate; the connection
    /// goes on.
    pub fn update_keys(&mut self, request_peer: bool) -> Result<(), Error> {
        self.check_writable()?;
        if matches!(self.phase, Phase::Connected12(_)) {
            return Err(Error::KeyUpdateUnavailable);
        }
        let request = if request_peer && !self.awaiting_key_update {
            self.awaiting_key_update = true;
            KeyUpdateRequest::Requested
        } else {
            KeyUpdateRequest::NotRequested
        };
        let result = self.send_key_update(request);
        self.settle(result)
    }

    /// Asks the client for a certificate after the handshake (§4.7.2),
    /// with a CertificateRequest whose context is 32 random bytes. The
    /// client answers with its next flight; the server checks the chain
    /// with the verifier of its
    /// [`post_handshake_auth`](crate::ServerConfigBuilder::post_handshake_auth)
    /// setting, and once the answer verifies,
    /// [`peer_certificates`](Connection::peer_certificates) holds the chain
    /// and the server sends new tickets, as OpenSSL does.
    ///
    /// # Errors
    ///
    /// [`Error::PostHandshakeAuthUnavailable`] on a client, when the client
    /// did not send `post_handshake_auth`, when the configuration sets no
    /// post-handshake verifier, or while an earlier request is unanswered;
    /// the connection goes on. Otherwise as for [`send`](Connection::send).
    pub fn request_client_certificate(&mut self) -> Result<(), Error> {
        self.check_writable()?;
        let Role::Server(config) = &self.role else {
            return Err(Error::PostHandshakeAuthUnavailable);
        };
        let offered = self.session.post_handshake_auth && self.pending_auth.is_none();
        let Phase::Connected(traffic) = &self.phase else {
            return Err(Error::PostHandshakeAuthUnavailable);
        };
        let transcript = match (config.post_handshake_auth(), &traffic.transcript) {
            (ClientAuth::None, _) | (_, None) => None,
            (_, Some(transcript)) => Some(transcript),
        };
        let Some(transcript) = transcript.filter(|_| offered) else {
            return Err(Error::PostHandshakeAuthUnavailable);
        };
        let mut transcript = transcript.clone();
        let schemes: Vec<u16> = config
            .requested_schemes()
            .iter()
            .map(|scheme| scheme.code())
            .collect();
        let mut context = alloc::vec![0u8; 32];
        if self.rng.fill_bytes(&mut context).is_err() {
            return self.settle(Err(Error::Random));
        }
        let authorities = config.certificate_authorities();
        let result =
            encode_certificate_request(&context, schemes, authorities).and_then(|request| {
                transcript.add(&request);
                self.writer.handshake(&request);
                self.writer.flush()
            });
        self.pending_auth = Some(Box::new(PendingAuth {
            context,
            transcript,
            stage: AuthStage::Certificate,
        }));
        self.settle(result)
    }

    /// Sends `close_notify` (§6.1). The connection sends nothing more, and
    /// still reads what the peer sends until its own `close_notify`.
    ///
    /// # Errors
    ///
    /// The error that ended a failed connection.
    pub fn close(&mut self) -> Result<(), Error> {
        if let Phase::Failed(error) = self.phase {
            return Err(error);
        }
        if self.local_closed {
            return Ok(());
        }
        self.local_closed = true;
        let result = self
            .writer
            .flush()
            .and_then(|()| self.writer.alert(Alert::new(AlertDescription::CloseNotify)));
        self.settle(result)
    }

    /// Whether the peer sent `close_notify`.
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// The TLS 1.3 cipher suite, once the server has chosen it; `None` in
    /// a TLS 1.2 connection, whose suite
    /// [`tls12_cipher_suite`](Connection::tls12_cipher_suite) gives.
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.session.suite
    }

    /// The version, once the server has chosen it.
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.session.version
    }

    /// The TLS 1.2 cipher suite, once the server has chosen it.
    pub fn tls12_cipher_suite(&self) -> Option<Tls12CipherSuite> {
        self.session.tls12_suite
    }

    /// Whether a TLS 1.2 connection uses the extended master secret, once
    /// both sides have offered it (RFC 7627).
    pub fn extended_master_secret(&self) -> bool {
        self.session.extended_master_secret
    }

    /// Whether a TLS 1.2 connection with a CBC suite runs
    /// encrypt-then-MAC, once both sides have offered it (RFC 7366).
    pub fn encrypt_then_mac(&self) -> bool {
        self.session.encrypt_then_mac
    }

    /// The key exchange group, once the server has chosen it; `None` for a
    /// resumption with no key exchange (`psk_ke`).
    pub fn group(&self) -> Option<NamedGroup> {
        self.session.group
    }

    /// Whether the handshake resumed a session: in TLS 1.3 with a ticket
    /// (§2.2), in TLS 1.2 by session ID or ticket (RFC 5246 §7.3, RFC
    /// 5077).
    pub fn is_resumed(&self) -> bool {
        self.session.resumed
    }

    /// The PSK identity of a TLS 1.2 connection with a pre-shared-key
    /// suite: on a server, the one the client sent, which may name no key
    /// the server has, as then the handshake failed; on a client, its own.
    pub fn psk_identity(&self) -> Option<&[u8]> {
        self.session.psk_identity.as_deref()
    }

    /// The scheme of this side's CertificateVerify, if it sent one.
    pub fn signature_scheme(&self) -> Option<SignatureScheme> {
        self.session.local_scheme
    }

    /// The scheme of the peer's CertificateVerify, once it is verified.
    pub fn peer_signature_scheme(&self) -> Option<SignatureScheme> {
        self.session.peer_scheme
    }

    /// On a client, the signature schemes the server's CertificateRequest
    /// named (TLS 1.3's `signature_algorithms`, TLS 1.2's
    /// `supported_signature_algorithms`), as code points in the server's
    /// order, unknown ones included, as `s_client` prints them under
    /// "Requested Signature Algorithms"; after a TLS 1.3 request after the
    /// handshake, that request's. `None` on a server, and on a client the
    /// server asked for no certificate.
    pub fn requested_signature_schemes(&self) -> Option<&[u16]> {
        self.session.requested_schemes.as_deref()
    }

    /// On a client of TLS 1.2, the certificate types of the server's
    /// CertificateRequest (RFC 5246 §7.4.4), as `s_client` prints them
    /// under "Client Certificate Types": 1 `rsa_sign`, 2 `dss_sign`, 64
    /// `ecdsa_sign`. `None` in TLS 1.3, which has no such field, on a
    /// server, and on a client the server asked for no certificate.
    pub fn requested_certificate_types(&self) -> Option<&[u8]> {
        self.session.requested_certificate_types.as_deref()
    }

    /// The certificate authorities the peer named, each the DER of a Name,
    /// in its order: on a client, those of the server's CertificateRequest
    /// (TLS 1.3's `certificate_authorities`, RFC 9846 §4.2.4; TLS 1.2's
    /// `certificate_authorities`, RFC 5246 §7.4.4), as `s_client` prints
    /// them under "Acceptable client certificate CA names"; on a server,
    /// those of a TLS 1.3 ClientHello's `certificate_authorities`, as
    /// `s_server` prints them under "Acceptable server certificate CA
    /// names". `None` when the peer named none: a client the server asked
    /// for no certificate, a TLS 1.3 request or ClientHello without the
    /// extension, and a TLS 1.2 server.
    pub fn requested_certificate_authorities(&self) -> Option<&[Vec<u8>]> {
        self.session.requested_authorities.as_deref()
    }

    /// The certificates the peer sent, end-entity first, once verified; in
    /// a resumed session, the ones of the session the ticket came from.
    pub fn peer_certificates(&self) -> &[Certificate] {
        &self.session.peer_certificates
    }

    /// On a client that asked for them
    /// ([`ClientConfigBuilder::status_request`](crate::ClientConfigBuilder::status_request)),
    /// the DER of the OCSP responses the server stapled, unread: one entry
    /// per certificate of [`peer_certificates`](Self::peer_certificates),
    /// end-entity first, `Some` where a response came. In TLS 1.3 any
    /// certificate's entry may carry one (RFC 9846 §4.4.2.1); in TLS 1.2
    /// only the end-entity certificate has one, from the CertificateStatus
    /// (RFC 6066 §8). Empty when the server stapled nothing, and after a
    /// resumption.
    pub fn ocsp_responses(&self) -> &[Option<Vec<u8>>] {
        &self.session.ocsp_responses
    }

    /// The ALPN protocol the server selected, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.session.alpn.as_deref()
    }

    /// On a server, the host name the client sent in `server_name`; on a
    /// client, the name it sent.
    pub fn server_name(&self) -> Option<&str> {
        self.session.server_name.as_deref()
    }

    /// On a client, whether it has read the server's answer to its
    /// extensions: the ServerHello in TLS 1.2, the EncryptedExtensions in
    /// TLS 1.3. `s_client` says `Can't use SSL_get_servername` from then
    /// on when it sent no name, as the oracle's servername callback does.
    pub fn server_extensions_read(&self) -> bool {
        match self.session.version {
            Some(ProtocolVersion::Tls12) => true,
            Some(ProtocolVersion::Tls13) => self.session.encrypted_extensions_read,
            None => false,
        }
    }

    /// Whether the server answered the first ClientHello with a
    /// HelloRetryRequest.
    pub fn hello_retried(&self) -> bool {
        self.session.hello_retried
    }

    /// TLS-Exporter (§7.5): fills `out` with keying material for `label`
    /// and `context`, where no context is the same as an empty one. In TLS
    /// 1.2 it is RFC 5705's, which keeps them apart: an empty context is
    /// in the seed with its length, as `SSL_export_keying_material` derives
    /// it with `use_context` set, and no context is not.
    ///
    /// # Errors
    ///
    /// [`Error::HandshakeIncomplete`] before the handshake finishes, and
    /// the errors of [`ExporterSecret::export`]; in TLS 1.2,
    /// [`Error::InvalidLabel`] for a label RFC 5705 reserves or a context
    /// over 65,535 bytes.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        match &self.phase {
            Phase::Connected(traffic) => {
                traffic
                    .exporter
                    .export(label, context.unwrap_or_default(), out)
            }
            Phase::Connected12(traffic) => traffic.export(label, context, out),
            _ => Err(Error::HandshakeIncomplete),
        }
    }

    /// TLS-Exporter (§7.5) under `early_exporter_secret`, for 0-RTT data:
    /// on a client that offered 0-RTT data, and on a server that took it.
    /// Its output, like 0-RTT data, can be replayed; use
    /// [`export_keying_material`](Connection::export_keying_material)
    /// otherwise.
    ///
    /// # Errors
    ///
    /// [`Error::EarlyDataUnavailable`] without 0-RTT data, and the errors
    /// of [`ExporterSecret::export`].
    pub fn export_early_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        match &self.session.early_exporter {
            Some(exporter) => exporter.export(label, context, out),
            None => Err(Error::EarlyDataUnavailable),
        }
    }

    fn seal_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        for chunk in data.chunks(self.writer.max_content()) {
            if self.writer.application_data(chunk)? == SealStatus::KeyUpdateNeeded {
                self.send_key_update(KeyUpdateRequest::NotRequested)?;
            }
        }
        Ok(())
    }

    fn check_writable(&self) -> Result<(), Error> {
        match self.phase {
            Phase::Failed(error) => Err(error),
            Phase::Client(_) | Phase::Server(_) | Phase::Client12(_) | Phase::Server12(_) => {
                Err(Error::HandshakeIncomplete)
            }
            Phase::Connected(_) | Phase::Connected12(_) if self.local_closed => {
                Err(Error::ConnectionClosed)
            }
            Phase::Connected(_) | Phase::Connected12(_) => Ok(()),
        }
    }

    /// Ends the connection on `error`, writing its alert unless the peer
    /// sent one or does not speak TLS.
    /// Reports what was written to the message callback.
    fn settle(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        if let Err(error) = result {
            wipe(&mut self.writer.pending);
            if let (Role::Server(config), Some(id)) = (&self.role, self.session.cached_id.take())
                && let Some(cache) = config.session_cache()
            {
                cache.remove(&id);
            }
            if !matches!(error, Error::PeerAlert(_) | Error::NotTls) {
                // A writer that cannot seal the alert leaves the transport to
                // end the connection.
                let _ = self.writer.alert(Alert::new(error.alert()));
            }
            self.phase = Phase::Failed(error);
        }
        self.report_sent();
        result
    }

    /// Passes what the writer logged to the message callback.
    fn report_sent(&mut self) {
        let version = self.role.message_version(&self.session, self.hello_version);
        if let (Some(log), Some(callback)) = (&mut self.writer.log, self.role.message_callback()) {
            log.report(version, callback);
        }
    }

    /// Passes one message received to the message callback, before the
    /// connection acts on it.
    fn report_received(&self, kind: MessageKind, bytes: &[u8]) {
        if let Some(callback) = self.role.message_callback() {
            callback.message(&Message {
                direction: Direction::Received,
                version: self.role.message_version(&self.session, self.hello_version),
                kind,
                bytes,
            });
        }
    }

    fn process(&mut self, now: UnixTime) -> Result<(), Error> {
        while !self.peer_closed {
            let next = self.reader.next_received_logged(self.read_log.as_mut());
            let version = self.role.message_version(&self.session, self.hello_version);
            if let (Some(log), Some(callback)) = (&mut self.read_log, self.role.message_callback())
            {
                log.report(version, callback);
            }
            let Some(received) = next? else {
                break;
            };
            match received {
                Received::Handshake(message) => {
                    // The state machine may change the reader's keys, so the
                    // message leaves the reader's buffer first.
                    let encoded = message.encoded.to_vec();
                    let (msg_type, body) = (encoded[0], &encoded[4..]);
                    self.report_received(MessageKind::Handshake, &encoded);
                    if msg_type == kind::CLIENT_HELLO
                        && let (Role::Server(_), Some(version)) = (&self.role, encoded.get(4..6))
                    {
                        self.hello_version = Some(u16::from_be_bytes([version[0], version[1]]));
                    }
                    match self.phase {
                        Phase::Connected(_) => {
                            self.post_handshake(msg_type, body, &encoded, now)?
                        }
                        Phase::Connected12(_) => self.post_handshake12(msg_type, body)?,
                        _ => {
                            self.step(now, |phase, cx| phase.handle(msg_type, body, &encoded, cx))?
                        }
                    }
                }
                Received::ChangeCipherSpec => {
                    self.step(now, |phase, cx| phase.change_cipher_spec(cx))?;
                }
                Received::Alert(alert) => {
                    // A server takes a ClientHello first and nothing else:
                    // both oracles answer any alert there, of either level,
                    // with unexpected_message, and report its record header
                    // alone to the message callback.
                    if matches!(&self.phase, Phase::Server(state) if state.awaits_first_hello()) {
                        return Err(Error::UnexpectedMessage);
                    }
                    self.report_received(MessageKind::Alert, &alert.encode());
                    self.on_alert(alert)?;
                    continue;
                }
                Received::ApplicationData(data) => match self.phase {
                    Phase::Connected12(_) => {
                        append_wiping(&mut self.received, &mut self.received_start, data);
                    }
                    Phase::Connected(_) => {
                        // A client's answer to a CertificateRequest comes
                        // whole, with nothing between its messages
                        // (§4.7.2).
                        if self
                            .pending_auth
                            .as_ref()
                            .is_some_and(|auth| !matches!(auth.stage, AuthStage::Certificate))
                        {
                            return Err(Error::UnexpectedMessage);
                        }
                        append_wiping(&mut self.received, &mut self.received_start, data);
                    }
                    Phase::Server(_) if self.session.early_open => {
                        if data.len() > self.session.early_data_left {
                            return Err(Error::TooMuchEarlyData);
                        }
                        self.session.early_data_left -= data.len();
                        append_wiping(
                            &mut self.received_early,
                            &mut self.received_early_start,
                            data,
                        );
                    }
                    _ => return Err(Error::UnexpectedMessage),
                },
            }
            self.report_sent();
            self.warnings = 0;
        }
        self.writer.flush()
    }

    fn on_alert(&mut self, alert: Alert) -> Result<(), Error> {
        // Before its ServerHello, a client that offered TLS 1.2 does not
        // know the version yet, and reads an alert as TLS 1.2 does: a
        // server of TLS 1.2 may warn with unrecognized_name before its
        // ServerHello (RFC 6066 §3), as OpenSSL 4.1.1's does for a name it
        // does not know, and OpenSSL's client goes on.
        let tls12 = match &self.phase {
            Phase::Client12(_) | Phase::Server12(_) | Phase::Connected12(_) => true,
            Phase::Client(state) => state.may_be_tls12(),
            _ => false,
        };
        // TLS 1.2 goes on after a warning (RFC 5246 §7.2), such as the
        // unrecognized_name some servers send, and ends on a fatal alert,
        // user_canceled included. In TLS 1.3 user_canceled is a closure
        // alert whatever its level, and every other alert but close_notify
        // is an error (RFC 9846 §6.1, §6.2). A run of the alerts passed over
        // is refused, so a peer cannot keep the connection busy with them.
        let passed_over = if tls12 {
            alert.level == AlertLevel::Warning
        } else {
            alert.description == AlertDescription::UserCanceled
        };
        match alert.description {
            AlertDescription::CloseNotify if self.is_connected() => {
                self.peer_closed = true;
                Ok(())
            }
            description if passed_over && description != AlertDescription::CloseNotify => {
                self.warnings += 1;
                if self.warnings > MAX_WARNINGS {
                    return Err(Error::UnexpectedMessage);
                }
                Ok(())
            }
            description => Err(Error::PeerAlert(description)),
        }
    }

    /// Hands one handshake message or a TLS 1.2 `change_cipher_spec` to the
    /// state machine through `step`, then installs the read key it chose
    /// and sets the reader for the state it reached.
    fn step(
        &mut self,
        now: UnixTime,
        step: impl FnOnce(Phase, &mut Context<'_>) -> Result<Phase, Error>,
    ) -> Result<(), Error> {
        let phase = core::mem::replace(&mut self.phase, Phase::Failed(Error::UnexpectedMessage));
        let mut cx = Context {
            rng: &mut *self.rng,
            out: &mut self.writer,
            session: &mut self.session,
            key_log: self.role.key_log(),
            now,
            read_key: None,
            read_limit: None,
            read_fragment_limit: None,
            early_skip: EarlySkip::None,
            read_key12: None,
        };
        let next = step(phase, &mut cx)?;
        let read_key = cx.read_key.take();
        let read_key12 = cx.read_key12.take();
        let read_limit = cx.read_limit;
        let read_fragment_limit = cx.read_fragment_limit;
        let early_skip = cx.early_skip;
        self.phase = next;
        if let Some(keys) = read_key {
            self.reader.set_opener(Opener::new(keys))?;
        }
        if let Some(opener) = read_key12 {
            self.reader.set_opener12(opener)?;
        }
        if let Some(limit) = read_limit {
            self.reader.set_record_limit(limit);
        }
        if let Some(limit) = read_fragment_limit {
            self.reader.set_fragment_limit(limit);
        }
        match self.phase {
            Phase::Connected(_) => self.reader.allow_change_cipher_spec(false),
            Phase::Server(_) => {
                let budget = match early_skip {
                    EarlySkip::AfterRetry(budget) => Some(budget),
                    _ => None,
                };
                self.reader.skip_early_data(budget);
                if let EarlySkip::Trial(budget) = early_skip {
                    self.reader.trial_skip(budget);
                }
                self.reader.allow_change_cipher_spec(true);
            }
            Phase::Client12(_) | Phase::Server12(_) => {
                self.reader.allow_change_cipher_spec(false);
                self.reader.deliver_change_cipher_spec(true);
                self.reader.set_tls12();
            }
            Phase::Connected12(_) => self.reader.deliver_change_cipher_spec(false),
            _ => {}
        }
        Ok(())
    }

    /// A handshake message after a TLS 1.2 handshake: a client answers a
    /// HelloRequest, and a server a ClientHello, with a `no_renegotiation`
    /// warning and goes on, as OpenSSL does by default (RFC 5246 §7.4.1.1,
    /// §7.4.1.2; SSL_CTX_set_options(3)). Nothing else may come.
    fn post_handshake12(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        let refused = match (&self.role, msg_type) {
            (Role::Client(_), kind::HELLO_REQUEST) => {
                if !body.is_empty() {
                    return Err(Error::DecodeError);
                }
                true
            }
            (Role::Server(_), kind::CLIENT_HELLO) => true,
            _ => false,
        };
        if !refused {
            return Err(Error::UnexpectedMessage);
        }
        if self.local_closed {
            return Ok(());
        }
        self.writer
            .alert(Alert::warning(AlertDescription::NoRenegotiation))
    }

    /// A handshake message after the handshake: a KeyUpdate; for a client,
    /// a NewSessionTicket or a CertificateRequest; for a server, the
    /// client's answer to its CertificateRequest.
    fn post_handshake(
        &mut self,
        msg_type: u8,
        body: &[u8],
        encoded: &[u8],
        now: UnixTime,
    ) -> Result<(), Error> {
        let answering = self
            .pending_auth
            .as_ref()
            .is_some_and(|auth| !matches!(auth.stage, AuthStage::Certificate));
        let is_client = matches!(self.role, Role::Client(_));
        match msg_type {
            kind::KEY_UPDATE if !answering => self.on_key_update(body),
            kind::NEW_SESSION_TICKET if is_client => self.on_ticket(body, now),
            kind::CERTIFICATE_REQUEST if is_client => self.on_certificate_request(body, encoded),
            kind::CERTIFICATE | kind::CERTIFICATE_VERIFY | kind::FINISHED if !is_client => {
                self.on_client_authentication(msg_type, body, encoded, now)
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }

    fn on_key_update(&mut self, body: &[u8]) -> Result<(), Error> {
        let Phase::Connected(traffic) = &mut self.phase else {
            return Err(Error::UnexpectedMessage);
        };
        let request = decode_key_update(body)?;
        traffic.read.update()?;
        let label = self.role.update_label(false);
        self.role.log(&self.session, label, traffic.read.as_bytes());
        self.reader
            .set_opener(Opener::new(traffic.read.traffic_keys()?))?;
        self.awaiting_key_update = false;
        if request == KeyUpdateRequest::Requested && !self.local_closed {
            self.send_key_update(KeyUpdateRequest::NotRequested)?;
        }
        Ok(())
    }

    /// A client's NewSessionTicket (§4.7.1): kept in the session store as
    /// a [`Ticket`], or checked and dropped without one.
    fn on_ticket(&mut self, body: &[u8], now: UnixTime) -> Result<(), Error> {
        let message = NewSessionTicket::decode(body)?;
        let (Role::Client(config), Phase::Connected(traffic)) = (&self.role, &self.phase) else {
            return Err(Error::UnexpectedMessage);
        };
        let (Some(store), Some(resumption), Some(suite)) = (
            config.session_store(),
            traffic.resumption.as_ref(),
            self.session.suite,
        ) else {
            return Ok(());
        };
        if message.lifetime == 0 {
            return Ok(());
        }
        let session = &self.session;
        let ticket = Ticket {
            suite,
            psk: resumption.ticket_psk(message.nonce)?,
            identity: message.ticket.to_vec(),
            age_add: message.age_add,
            lifetime: message.lifetime.min(MAX_TICKET_LIFETIME),
            received: now,
            max_early_data: message.max_early_data.unwrap_or(0),
            group: session.origin_group,
            alpn: session.alpn.clone(),
            record_size_limit: session.peer_record_size_limit,
            server_certificates: session.peer_certificates.clone(),
            server_name: session
                .server_name
                .clone()
                .filter(|_| session.server_name_acknowledged),
        };
        store.put(session.server_name.as_deref(), ticket);
        Ok(())
    }

    /// A client's answer to a CertificateRequest after the handshake
    /// (§4.7.2): its certificate, if it has one that signs with a scheme
    /// the request names, a CertificateVerify, and a Finished keyed from
    /// its current application traffic secret (§4.5), or an empty
    /// Certificate and a Finished.
    fn on_certificate_request(&mut self, body: &[u8], encoded: &[u8]) -> Result<(), Error> {
        let Role::Client(config) = &self.role else {
            return Err(Error::UnexpectedMessage);
        };
        if !config.post_handshake_auth() {
            return Err(Error::UnexpectedMessage);
        }
        let request = CertificateRequest::decode(body)?;
        if request.context.is_empty() {
            return Err(Error::IllegalParameter);
        }
        let list = read_scheme_list(
            request
                .extensions
                .get(SIGNATURE_ALGORITHMS)
                .ok_or(Error::MissingExtension)?,
        )?;
        self.session.requested_schemes = Some(list.iter().collect());
        self.session.requested_authorities = crate::message::requested_authorities(&request)?;
        let Phase::Connected(traffic) = &mut self.phase else {
            return Err(Error::UnexpectedMessage);
        };
        if self.local_closed {
            return Ok(());
        }
        let mut transcript = traffic.transcript.clone().ok_or(Error::UnexpectedMessage)?;
        transcript.add(encoded);
        let certified = config.answer(
            true,
            self.session
                .requested_schemes
                .as_deref()
                .unwrap_or_default(),
            self.session.requested_authorities.as_deref(),
            None,
        )?;
        let chain = certified.map_or(&[][..], |(certified, _)| certified.chain());
        let message =
            encode_certificate(request.context, chain.iter().map(Certificate::to_der), &[])?;
        self.writer.handshake(&message);
        transcript.add(&message);
        if let Some((certified, scheme)) = certified {
            let content = certificate_verify_content(Signer::Client, transcript.hash()?.as_bytes());
            let signature = scheme.sign(certified.key(), &content, &mut *self.rng)?;
            let message = encode_certificate_verify(scheme.code(), &signature)?;
            self.writer.handshake(&message);
            transcript.add(&message);
            self.session.local_scheme = Some(scheme);
        }
        let verify_data = traffic
            .write
            .finished_key()?
            .verify_data(&transcript.hash()?)?;
        self.writer
            .handshake(&encode_finished(verify_data.as_bytes())?);
        self.writer.flush()
    }

    /// The server's side of post-handshake authentication: the client's
    /// Certificate, CertificateVerify, and Finished, checked as in the
    /// handshake (§4.5, §4.7.2).
    fn on_client_authentication(
        &mut self,
        msg_type: u8,
        body: &[u8],
        encoded: &[u8],
        now: UnixTime,
    ) -> Result<(), Error> {
        let Role::Server(config) = &self.role else {
            return Err(Error::UnexpectedMessage);
        };
        let (verifier, required) = match config.post_handshake_auth() {
            ClientAuth::None => return Err(Error::UnexpectedMessage),
            ClientAuth::Optional(verifier) => (verifier, false),
            ClientAuth::Required(verifier) => (verifier, true),
        };
        let Phase::Connected(traffic) = &mut self.phase else {
            return Err(Error::UnexpectedMessage);
        };
        let Some(mut auth) = self.pending_auth.take() else {
            return Err(Error::UnexpectedMessage);
        };
        let stage = core::mem::replace(&mut auth.stage, AuthStage::Certificate);
        auth.stage = match (stage, msg_type) {
            (AuthStage::Certificate, kind::CERTIFICATE) => {
                let message = CertificateMessage::decode(body)?;
                if message.context != auth.context {
                    return Err(Error::IllegalParameter);
                }
                let mut chain = Vec::with_capacity(message.entries.len());
                for entry in &message.entries {
                    entry.extensions.check_offered(&[], &[])?;
                    chain.push(
                        Certificate::from_der(entry.cert_data)
                            .map_err(|_| Error::BadCertificate)?,
                    );
                }
                auth.transcript.add(encoded);
                match chain.split_first() {
                    None if required => return Err(Error::CertificateRequired),
                    None => AuthStage::Finished {
                        chain,
                        scheme: None,
                    },
                    Some((end_entity, intermediates)) => {
                        let key = end_entity
                            .public_key()
                            .map_err(|_| Error::UnsupportedCertificate)?;
                        verifier.verify_with_key(
                            end_entity,
                            &key,
                            intermediates,
                            &[],
                            None,
                            now,
                        )?;
                        AuthStage::CertificateVerify {
                            chain,
                            key: Box::new(key),
                        }
                    }
                }
            }
            (AuthStage::CertificateVerify { chain, key }, kind::CERTIFICATE_VERIFY) => {
                let scheme = server::check_client_signature(
                    body,
                    config.requested_schemes(),
                    &key,
                    &auth.transcript,
                )?;
                auth.transcript.add(encoded);
                AuthStage::Finished {
                    chain,
                    scheme: Some(scheme),
                }
            }
            (AuthStage::Finished { chain, scheme }, kind::FINISHED) => {
                traffic
                    .read
                    .finished_key()?
                    .verify(&auth.transcript.hash()?, body)?;
                self.session.peer_certificates = chain.into();
                self.session.peer_scheme = scheme;
                let count = config.num_tickets();
                return server::send_tickets(
                    config,
                    &mut self.session,
                    traffic,
                    count,
                    &mut *self.rng,
                    now,
                    &mut self.writer,
                );
            }
            _ => return Err(Error::UnexpectedMessage),
        };
        self.pending_auth = Some(auth);
        Ok(())
    }

    fn send_key_update(&mut self, request: KeyUpdateRequest) -> Result<(), Error> {
        let Phase::Connected(traffic) = &mut self.phase else {
            return Err(Error::HandshakeIncomplete);
        };
        if self.write_epoch >= MAX_WRITE_EPOCH {
            return Err(Error::KeyExhausted);
        }
        self.writer.handshake(&encode_key_update(request)?);
        self.writer.flush()?;
        traffic.write.update()?;
        let label = self.role.update_label(true);
        self.role
            .log(&self.session, label, traffic.write.as_bytes());
        self.writer.set_keys(&traffic.write)?;
        self.write_epoch += 1;
        Ok(())
    }
}

/// Copies what `buffer` holds after `start` into `buf`, wiping the buffer
/// once it is all read, and returns how many bytes it copied.
fn read_from(buffer: &mut Vec<u8>, start: &mut usize, buf: &mut [u8]) -> usize {
    let waiting = &buffer[*start..];
    let len = waiting.len().min(buf.len());
    buf[..len].copy_from_slice(&waiting[..len]);
    *start += len;
    if *start == buffer.len() {
        wipe(buffer);
        *start = 0;
    }
    len
}

impl Drop for Connection {
    fn drop(&mut self) {
        wipe(&mut self.received);
        wipe(&mut self.received_early);
        wipe(&mut self.writer.pending);
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let role = match self.role {
            Role::Client(_) => "client",
            Role::Server(_) => "server",
        };
        f.debug_struct("Connection")
            .field("role", &role)
            .field("handshaking", &self.is_handshaking())
            .field("error", &self.error())
            .field("cipher_suite", &self.session.suite)
            .field("group", &self.session.group)
            .finish_non_exhaustive()
    }
}
