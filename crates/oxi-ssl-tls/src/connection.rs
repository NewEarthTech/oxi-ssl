//! The sans-I/O connection (ADR 0009): bytes from the peer go in through
//! [`Connection::receive`], bytes for the peer come out of
//! [`Connection::take_output`], and application data goes in through
//! [`Connection::send`] and out through [`Connection::read`].
//!
//! The handshake itself is the client's or the server's state machine
//! (`client` and `server`), whose states are types. This module owns what
//! both roles share: the record layer on each side, the transcript of
//! received messages, key changes, alerts, and, after the handshake,
//! KeyUpdate, close_notify, and the exporter.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_rand::Rng;
use oxi_ssl_x509::Certificate;
use zeroize::Zeroize;

use crate::config::BoxedRng;
use crate::deframer::append_wiping;
use crate::deframer::{MessageReader, Received};
use crate::message::{
    KeyUpdateRequest, check_new_session_ticket, decode_key_update, encode_key_update, kind,
};
use crate::record::LEGACY_VERSION;
use crate::{
    Alert, AlertDescription, CipherSuite, ClientConfig, ContentType, Error, ExporterSecret, KeyLog,
    MAX_PLAINTEXT_LEN, NamedGroup, Opener, SealStatus, Sealer, ServerConfig, SignatureScheme,
    TrafficKeys, TrafficSecret, UnixTime, client, server, write_plaintext,
};

/// The longest handshake message accepted: room for a Certificate holding
/// a chain of SLH-DSA-SHA2-256f certificates, at about 50 KB each.
const MAX_HANDSHAKE_MESSAGE_LEN: usize = 1 << 18;

/// The most 0-RTT bytes a server drops after a HelloRetryRequest: the
/// largest early-data limit OpenSSL advertises by default, 16,384 bytes,
/// plus one record's overhead.
const EARLY_DATA_SKIP: usize = (1 << 14) + 256 + 5;

/// The last write epoch a sender may reach (§4.7.3): 2^48 − 1. Application
/// data starts at epoch 3.
const MAX_WRITE_EPOCH: u64 = (1 << 48) - 1;

/// What a connection has agreed with its peer so far.
#[derive(Default)]
pub(crate) struct Session {
    pub(crate) client_random: [u8; 32],
    pub(crate) suite: Option<CipherSuite>,
    pub(crate) group: Option<NamedGroup>,
    pub(crate) local_scheme: Option<SignatureScheme>,
    pub(crate) peer_scheme: Option<SignatureScheme>,
    pub(crate) peer_certificates: Vec<Certificate>,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) server_name: Option<String>,
    pub(crate) hello_retried: bool,
}

/// The record version of a client's first ClientHello (§5.1). Every other
/// record carries [`LEGACY_VERSION`].
const FIRST_CLIENT_HELLO_VERSION: u16 = 0x0301;

/// The write side of the record layer: handshake messages wait in
/// `pending` until the key they go under changes or the flight ends, then
/// are sealed into records of at most 2^14 bytes.
#[derive(Default)]
pub(crate) struct RecordWriter {
    sealer: Option<Sealer>,
    pending: Vec<u8>,
    out: Vec<u8>,
    change_cipher_spec_sent: bool,
}

impl RecordWriter {
    /// Writes a client's first ClientHello in the clear.
    pub(crate) fn first_client_hello(&mut self, message: &[u8]) -> Result<(), Error> {
        self.plaintext(FIRST_CLIENT_HELLO_VERSION, message)
    }

    /// Writes any other handshake message that goes in the clear: a
    /// second ClientHello, a ServerHello, or a HelloRetryRequest.
    pub(crate) fn plaintext_handshake(&mut self, message: &[u8]) -> Result<(), Error> {
        self.plaintext(LEGACY_VERSION, message)
    }

    fn plaintext(&mut self, version: u16, message: &[u8]) -> Result<(), Error> {
        self.flush()?;
        for fragment in message.chunks(MAX_PLAINTEXT_LEN) {
            write_plaintext(ContentType::Handshake, version, fragment, &mut self.out)?;
        }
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
        write_plaintext(
            ContentType::ChangeCipherSpec,
            LEGACY_VERSION,
            &[1],
            &mut self.out,
        )
    }

    /// Queues a handshake message under the current write key.
    pub(crate) fn handshake(&mut self, message: &[u8]) {
        self.pending.extend_from_slice(message);
    }

    /// Seals every queued handshake message.
    pub(crate) fn flush(&mut self) -> Result<(), Error> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let mut pending = core::mem::take(&mut self.pending);
        let sealer = self.sealer.as_mut().ok_or(Error::InvalidRecord)?;
        let sealed = pending.chunks(MAX_PLAINTEXT_LEN).try_for_each(|fragment| {
            sealer
                .seal(ContentType::Handshake, fragment, 0, &mut self.out)
                .map(drop)
        });
        pending.zeroize();
        sealed
    }

    /// Seals what is queued under the old key, then protects every record
    /// from now on with the keys of `secret`.
    pub(crate) fn set_keys(&mut self, secret: &TrafficSecret) -> Result<(), Error> {
        self.flush()?;
        self.sealer = Some(Sealer::new(secret.traffic_keys()?));
        Ok(())
    }

    fn application_data(&mut self, data: &[u8]) -> Result<SealStatus, Error> {
        let sealer = self.sealer.as_mut().ok_or(Error::HandshakeIncomplete)?;
        sealer.seal(ContentType::ApplicationData, data, 0, &mut self.out)
    }

    /// Writes an alert, protected once a write key is in place.
    fn alert(&mut self, alert: Alert) -> Result<(), Error> {
        match &mut self.sealer {
            Some(sealer) => sealer
                .seal(ContentType::Alert, &alert.encode(), 0, &mut self.out)
                .map(drop),
            None => write_plaintext(
                ContentType::Alert,
                LEGACY_VERSION,
                &alert.encode(),
                &mut self.out,
            ),
        }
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
    /// Set by a server that answered a ClientHello offering early data
    /// with a HelloRetryRequest, so the 0-RTT records are dropped.
    pub(crate) skip_early_data: bool,
}

impl Context<'_> {
    /// Logs one secret under its NSS key log label.
    pub(crate) fn log(&self, label: &str, secret: &[u8]) {
        if let Some(key_log) = self.key_log {
            key_log.log(label, &self.session.client_random, secret);
        }
    }
}

/// The secrets a connection keeps after its handshake.
pub(crate) struct Traffic {
    pub(crate) read: TrafficSecret,
    pub(crate) write: TrafficSecret,
    pub(crate) exporter: ExporterSecret,
}

/// Where the connection is.
pub(crate) enum Phase {
    Client(client::State),
    Server(server::State),
    Connected(Box<Traffic>),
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
            Self::Connected(_) | Self::Failed(_) => Err(Error::UnexpectedMessage),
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
}

/// One TLS 1.3 connection, client or server, with no I/O of its own.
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
/// once the data received before is read.
///
/// On any error the connection writes the alert the error names
/// ([`Error::alert`]) to its output, unless the peer sent one, and every
/// later call returns the same error.
///
/// The connection does not resume sessions: a server sends no
/// NewSessionTicket and ignores a ClientHello's `pre_shared_key`, and a
/// client ignores a NewSessionTicket.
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
    peer_closed: bool,
    local_closed: bool,
    /// Whether this side sent a KeyUpdate with `update_requested` that the
    /// peer has not answered yet.
    awaiting_key_update: bool,
    write_epoch: u64,
}

impl Connection {
    fn new(role: Role, rng: BoxedRng, phase: Phase) -> Self {
        Self {
            role,
            phase,
            rng,
            reader: MessageReader::new(MAX_HANDSHAKE_MESSAGE_LEN),
            writer: RecordWriter::default(),
            session: Session::default(),
            received: Vec::new(),
            received_start: 0,
            peer_closed: false,
            local_closed: false,
            awaiting_key_update: false,
            write_epoch: 3,
        }
    }

    /// A client connection, which writes its ClientHello at once.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails.
    pub fn client(config: Arc<ClientConfig>, mut rng: BoxedRng) -> Result<Self, Error> {
        let mut writer = RecordWriter::default();
        let mut session = Session::default();
        let mut cx = Context {
            rng: &mut *rng,
            out: &mut writer,
            session: &mut session,
            key_log: config.key_log(),
            now: UnixTime(0),
            read_key: None,
            skip_early_data: false,
        };
        let state = client::start(Arc::clone(&config), &mut cx)?;
        let mut connection = Self::new(Role::Client(config), rng, Phase::Client(state));
        connection.writer = writer;
        connection.session = session;
        connection.reader.allow_change_cipher_spec(true);
        Ok(connection)
    }

    /// A server connection waiting for a ClientHello.
    pub fn server(config: Arc<ServerConfig>, rng: BoxedRng) -> Self {
        let phase = Phase::Server(server::start(Arc::clone(&config)));
        Self::new(Role::Server(config), rng, phase)
    }

    /// Takes bytes the peer sent, any number at a time, and handles every
    /// whole record among them. `now` is the caller's clock, which the
    /// certificate verifier receives.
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
        matches!(self.phase, Phase::Client(_) | Phase::Server(_))
    }

    /// Whether the handshake finished and the connection has not failed.
    pub fn is_connected(&self) -> bool {
        matches!(self.phase, Phase::Connected(_))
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

    /// Copies application data the peer sent into `buf`, and returns how
    /// many bytes it copied: 0 when none is waiting.
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        let waiting = &self.received[self.received_start..];
        let len = waiting.len().min(buf.len());
        buf[..len].copy_from_slice(&waiting[..len]);
        self.received_start += len;
        if self.received_start == self.received.len() {
            self.received.zeroize();
            self.received_start = 0;
        }
        len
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
    /// the 2^48 − 1 epochs §4.7.3 allows.
    pub fn update_keys(&mut self, request_peer: bool) -> Result<(), Error> {
        self.check_writable()?;
        let request = if request_peer && !self.awaiting_key_update {
            self.awaiting_key_update = true;
            KeyUpdateRequest::Requested
        } else {
            KeyUpdateRequest::NotRequested
        };
        let result = self.send_key_update(request);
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

    /// The cipher suite, once the server has chosen it.
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.session.suite
    }

    /// The key exchange group, once the server has chosen it.
    pub fn group(&self) -> Option<NamedGroup> {
        self.session.group
    }

    /// The scheme of this side's CertificateVerify, if it sent one.
    pub fn signature_scheme(&self) -> Option<SignatureScheme> {
        self.session.local_scheme
    }

    /// The scheme of the peer's CertificateVerify, once it is verified.
    pub fn peer_signature_scheme(&self) -> Option<SignatureScheme> {
        self.session.peer_scheme
    }

    /// The certificates the peer sent, end-entity first, once verified.
    pub fn peer_certificates(&self) -> &[Certificate] {
        &self.session.peer_certificates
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

    /// Whether the server answered the first ClientHello with a
    /// HelloRetryRequest.
    pub fn hello_retried(&self) -> bool {
        self.session.hello_retried
    }

    /// TLS-Exporter (§7.5): fills `out` with keying material for `label`
    /// and `context`.
    ///
    /// # Errors
    ///
    /// [`Error::HandshakeIncomplete`] before the handshake finishes, and
    /// the errors of [`ExporterSecret::export`].
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        match &self.phase {
            Phase::Connected(traffic) => traffic.exporter.export(label, context, out),
            _ => Err(Error::HandshakeIncomplete),
        }
    }

    fn seal_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        for chunk in data.chunks(MAX_PLAINTEXT_LEN) {
            if self.writer.application_data(chunk)? == SealStatus::KeyUpdateNeeded {
                self.send_key_update(KeyUpdateRequest::NotRequested)?;
            }
        }
        Ok(())
    }

    fn check_writable(&self) -> Result<(), Error> {
        match self.phase {
            Phase::Failed(error) => Err(error),
            Phase::Client(_) | Phase::Server(_) => Err(Error::HandshakeIncomplete),
            Phase::Connected(_) if self.local_closed => Err(Error::ConnectionClosed),
            Phase::Connected(_) => Ok(()),
        }
    }

    /// Ends the connection on `error`, writing its alert unless the peer
    /// sent one.
    fn settle(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        let Err(error) = result else {
            return Ok(());
        };
        self.writer.pending.clear();
        if !matches!(error, Error::PeerAlert(_)) {
            // A writer that cannot seal the alert leaves the transport to
            // end the connection.
            let _ = self.writer.alert(Alert::new(error.alert()));
        }
        self.phase = Phase::Failed(error);
        Err(error)
    }

    fn process(&mut self, now: UnixTime) -> Result<(), Error> {
        while !self.peer_closed {
            let Some(received) = self.reader.next_received()? else {
                break;
            };
            match received {
                Received::Handshake(message) => {
                    // The state machine may change the reader's keys, so the
                    // message leaves the reader's buffer first.
                    let encoded = message.encoded.to_vec();
                    let (msg_type, body) = (encoded[0], &encoded[4..]);
                    if matches!(self.phase, Phase::Connected(_)) {
                        self.post_handshake(msg_type, body)?;
                    } else {
                        self.handshake(msg_type, body, &encoded, now)?;
                    }
                }
                Received::Alert(alert) => self.on_alert(alert)?,
                Received::ApplicationData(data) => {
                    if !matches!(self.phase, Phase::Connected(_)) {
                        return Err(Error::UnexpectedMessage);
                    }
                    append_wiping(&mut self.received, &mut self.received_start, data);
                }
            }
        }
        self.writer.flush()
    }

    fn on_alert(&mut self, alert: Alert) -> Result<(), Error> {
        match alert.description {
            AlertDescription::CloseNotify if self.is_connected() => {
                self.peer_closed = true;
                Ok(())
            }
            AlertDescription::UserCanceled => Ok(()),
            description => Err(Error::PeerAlert(description)),
        }
    }

    /// Hands one handshake message to the state machine, then installs the
    /// read key it chose.
    fn handshake(
        &mut self,
        msg_type: u8,
        body: &[u8],
        encoded: &[u8],
        now: UnixTime,
    ) -> Result<(), Error> {
        let phase = core::mem::replace(&mut self.phase, Phase::Failed(Error::UnexpectedMessage));
        let mut cx = Context {
            rng: &mut *self.rng,
            out: &mut self.writer,
            session: &mut self.session,
            key_log: self.role.key_log(),
            now,
            read_key: None,
            skip_early_data: false,
        };
        let next = phase.handle(msg_type, body, encoded, &mut cx)?;
        let read_key = cx.read_key.take();
        let skip_early_data = cx.skip_early_data;
        self.phase = next;
        if let Some(keys) = read_key {
            self.reader.set_opener(Opener::new(keys))?;
        }
        match self.phase {
            Phase::Connected(_) => self.reader.allow_change_cipher_spec(false),
            Phase::Server(_) => {
                let budget = if skip_early_data { EARLY_DATA_SKIP } else { 0 };
                self.reader.skip_early_data(budget);
                self.reader.allow_change_cipher_spec(true);
            }
            _ => {}
        }
        Ok(())
    }

    /// A handshake message after the handshake: a KeyUpdate, or a
    /// NewSessionTicket for a client, which keeps nothing of it.
    fn post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        let Phase::Connected(traffic) = &mut self.phase else {
            return Err(Error::UnexpectedMessage);
        };
        match msg_type {
            kind::KEY_UPDATE => {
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
            kind::NEW_SESSION_TICKET if matches!(self.role, Role::Client(_)) => {
                check_new_session_ticket(body)
            }
            _ => Err(Error::UnexpectedMessage),
        }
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

impl Drop for Connection {
    fn drop(&mut self) {
        self.received.zeroize();
        self.writer.pending.zeroize();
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
