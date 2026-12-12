//! One TLS connection over a socket: the sans-I/O [`Connection`] fed the
//! socket's bytes and stdin's from the event channel, with the byte
//! counts `s_client` prints.
//!
//! A link reads its socket on the command's own thread while the command
//! waits on the socket alone: through the handshake, and in a transfer
//! once stdin has ended, as many records as have come in one read, with no
//! thread in between. The first time the command waits on the socket and
//! stdin both, the link starts the socket's reader thread
//! ([`super::input::pump_socket`]), whose bytes come on the event channel
//! beside stdin's from then on: std has no `poll`, so a thread per stream
//! is how a command waits on two.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::ops::Range;
use std::sync::mpsc::Receiver;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use oxi_ssl::tls::{Connection, Error, UnixTime};

use super::hello::{Capture, Offer};
use super::input::{Event, READ, SocketReader, TICK};
use super::socket::Socket;

/// The record header: type, version, and length (RFC 9846 §5.1).
const HEADER: usize = 5;
/// The longest record fragment in any version: TLS 1.2's ciphertext, 2^14 +
/// 2048 bytes (RFC 5246 §6.2.3).
const MAX_RECORD: usize = (1 << 14) + 2048;

/// The system clock as the connection takes it.
pub fn now() -> UnixTime {
    UnixTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
}

/// Why a handshake did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The connection failed; the alert it sent is on the wire.
    Tls(Error),
    /// The socket failed.
    Socket,
}

/// What a link waited for.
#[derive(Debug, PartialEq, Eq)]
pub enum Arrival {
    /// This many bytes from the socket, which the link keeps for
    /// [`Link::receive_record`].
    Net(usize),
    /// The socket ended: the peer closed it, or, with `true`, a read
    /// failed, as on a connection the peer reset.
    NetEnd(bool),
    /// A chunk of stdin.
    Input(Vec<u8>),
    /// Stdin ended.
    InputEnd,
}

/// A connection's socket and the events it waits on.
pub struct Link<'e> {
    /// Which connection the socket's events belong to.
    id: u64,
    socket: Socket,
    events: &'e Receiver<Event>,
    /// Stdin events that came while the connection was not reading stdin.
    pending: VecDeque<Event>,
    /// What the socket gave: the bytes the connection has not taken are
    /// `inbox[taken..filled]`, and a read lands at `inbox[filled..]`.
    inbox: Vec<u8>,
    taken: usize,
    filled: usize,
    /// The bytes read and written up to the end of the handshake.
    pub handshake_read: usize,
    /// See [`Link::handshake_read`].
    pub handshake_written: usize,
    written: usize,
    /// Whether the peer closed the socket.
    pub net_ended: bool,
    /// Whether it ended in a failed read, as when the peer resets it.
    net_failed: bool,
    /// The client's first ClientHello, on a server that asked for it.
    capture: Option<Capture>,
    /// The socket's reader thread.
    reader: SocketReader,
    /// Whether this thread reads the socket, the reader thread not started.
    reading_here: bool,
    /// Whether the socket is non-blocking (`-nbio`).
    nonblocking: bool,
}

impl<'e> Link<'e> {
    /// A link for connection `id` over `socket`, which this thread reads
    /// until it must wait on stdin as well and starts `reader`, a thread
    /// [`super::input::pump_socket`] made, whose events come on `events`.
    /// `nonblocking` says the socket is non-blocking (`-nbio`).
    pub fn new(
        id: u64,
        socket: Socket,
        events: &'e Receiver<Event>,
        pending: VecDeque<Event>,
        reader: SocketReader,
        nonblocking: bool,
    ) -> Self {
        // Each read here waits a tick at most, as the reader thread's do,
        // so it looks at the stop while the peer is silent.
        let _ = socket.set_read_timeout(Some(TICK));
        Self {
            id,
            socket,
            events,
            pending,
            inbox: Vec::new(),
            taken: 0,
            filled: 0,
            handshake_read: 0,
            handshake_written: 0,
            written: 0,
            net_ended: false,
            net_failed: false,
            capture: None,
            reader,
            reading_here: true,
            nonblocking,
        }
    }

    /// Keeps the ClientHello the handshake reads, for [`Link::offer`].
    pub fn capture_hello(&mut self) {
        self.capture = Some(Capture::default());
    }

    /// What the client's ClientHello offered, once it has come.
    pub fn offer(&self) -> Option<Offer> {
        self.capture.as_ref().and_then(Capture::offer)
    }

    /// Stops reading the socket at `at` and says the connection ended,
    /// whatever the peer does.
    pub fn stop_reading_at(&self, at: Instant) {
        self.reader.stop().at(at);
    }

    /// The stdin events this link has not handed out, for the next one.
    /// Reading stops, and the reader thread's events are taken until it
    /// ends: a reader waiting on a full channel would keep the scope that
    /// joins it from ending. The shutdown wakes a read at once where the
    /// system lets it, and on Windows the reader stops within its tick. A
    /// reader thread never started ends unread when the link is gone, and
    /// the stdin events still on the channel wait there for the next link;
    /// this thread reads what is left on the socket first.
    pub fn into_pending(mut self) -> VecDeque<Event> {
        self.reader.stop().at(Instant::now());
        if self.reading_here {
            self.read_what_is_left();
        }
        let _ = self.socket.shutdown(Shutdown::Both);
        if !self.reading_here {
            while self.wait_net().is_some() {}
        }
        self.pending
    }

    /// Ends this side's writing, then reads and drops what the peer still
    /// sends, until it closes or a tick has passed. A socket closed over
    /// bytes nobody read, such as the session tickets a server sends after
    /// the handshake, ends in a reset instead of a close, and Windows
    /// answers a reset by dropping what its side has not read yet, the
    /// last data sent to it included. A started reader thread reads the
    /// socket until the stop, which leaves nothing for this to read.
    fn read_what_is_left(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Write);
        if self.nonblocking {
            let _ = self.socket.set_nonblocking(false);
        }
        let until = Instant::now() + TICK;
        let mut left = [0u8; 4096];
        while !self.net_ended {
            let now = Instant::now();
            if now >= until || self.socket.set_read_timeout(Some(until - now)).is_err() {
                break;
            }
            match self.socket.read(&mut left) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }

    /// Counts the bytes a proxy's tunnel or a STARTTLS dialogue read and
    /// wrote before the handshake, which the oracle counts among the
    /// handshake's.
    pub fn count_before_tls(&mut self, read: usize, written: usize) {
        self.handshake_read += read;
        self.written += written;
    }

    /// The bytes written so far, those before TLS included.
    pub fn written(&self) -> usize {
        self.written
    }

    /// The socket.
    pub fn socket(&self) -> &Socket {
        &self.socket
    }

    /// Sends what the connection has written.
    ///
    /// # Errors
    ///
    /// When the socket fails.
    pub fn flush(&mut self, connection: &mut Connection) -> Result<(), Failure> {
        let output = connection.take_output();
        if output.is_empty() {
            return Ok(());
        }
        self.written += output.len();
        self.socket
            .send_all(&output)
            .and_then(|()| self.socket.flush())
            .map_err(|_| Failure::Socket)
    }

    /// Writes `bytes` to the socket as they are, outside TLS.
    pub fn write_raw(&mut self, bytes: &[u8]) {
        let _ = self.socket.send_all(bytes);
    }

    /// Runs the handshake to its end, a record at a time as
    /// [`Link::receive_record`] hands them over, so the bytes it read are
    /// counted as the oracle counts them. What came after its last record
    /// waits for [`Link::receive_record`].
    ///
    /// # Errors
    ///
    /// The error that ended the connection, whose alert has been sent.
    pub fn handshake(&mut self, connection: &mut Connection) -> Result<(), Failure> {
        let result = self.run_handshake(connection);
        self.handshake_written = self.written;
        result
    }

    fn run_handshake(&mut self, connection: &mut Connection) -> Result<(), Failure> {
        self.flush(connection)?;
        while connection.is_handshaking() {
            if self.wait_net().is_none() {
                let result = connection.end_of_input();
                self.flush(connection)?;
                return Err(Failure::Tls(
                    result.err().unwrap_or(Error::ConnectionClosed),
                ));
            }
            while connection.is_handshaking() {
                let Some(record) = self.take_record() else {
                    break;
                };
                if let Some(capture) = &mut self.capture {
                    capture.record(&self.inbox[record.clone()]);
                }
                self.handshake_read += record.len();
                let result = connection.receive(&self.inbox[record.clone()], now());
                // A record of a type the connection takes nowhere here, such
                // as an alert in the clear once records are protected, is
                // refused at its header, as the oracle refuses it, so its
                // body is not counted.
                if matches!(result, Err(Error::UnexpectedRecord)) {
                    self.handshake_read -= record.len().saturating_sub(HEADER);
                }
                self.flush(connection)?;
                result.map_err(Failure::Tls)?;
            }
        }
        Ok(())
    }

    /// Hands `connection` the next whole record the socket has given, the
    /// bytes that came with the handshake's last included, and gives what
    /// the connection made of it; `None` until a whole record has come.
    /// After the handshake the commands hand the connection one record at a
    /// time, as the oracle reads them, and print what each gave before the
    /// next.
    ///
    /// A header that starts no record (a type TLS does not define, a
    /// version that is not 3.x, such as the start of an HTTP request, or a
    /// length over 2^14 + 2048) is handed over alone as soon as its five
    /// bytes have come, so the connection refuses it at once, as the oracle
    /// does after reading those five bytes, rather than waiting for a
    /// record that never ends.
    pub fn receive_record(&mut self, connection: &mut Connection) -> Option<Result<(), Error>> {
        let record = self.take_record()?;
        Some(connection.receive(&self.inbox[record], now()))
    }

    /// Where the next whole record lies in the inbox, taken out of what is
    /// unread; see [`Link::receive_record`].
    fn take_record(&mut self) -> Option<Range<usize>> {
        let len = record_len(&self.inbox[self.taken..self.filled])?;
        let record = self.taken..self.taken + len;
        self.taken = record.end;
        Some(record)
    }

    /// The next event for this connection: what the socket holds already,
    /// then a stdin event kept earlier, then whatever comes. With `stdin`
    /// false, stdin events are kept for later and only the socket's are
    /// handed out.
    pub fn next(&mut self, stdin: bool) -> Arrival {
        if self.reading_here {
            if !stdin || self.net_ended {
                return arrival_of_net(self.wait_net(), self.net_failed);
            }
            while let Ok(event) = self.events.try_recv() {
                if matches!(event, Event::Input(_) | Event::InputEnd) {
                    self.pending.push_back(event);
                }
            }
            if !self.pending.is_empty() {
                // The socket goes first, as in the oracle's loop: what has
                // come from the peer is handled before the next chunk of
                // stdin.
                if let Some(arrived) = self.read_ready() {
                    return arrived;
                }
                return self
                    .pending
                    .pop_front()
                    .map_or(Arrival::InputEnd, arrival_of_stdin);
            }
            self.reading_here = false;
            self.reader.start();
        }
        // The socket goes first here too: its events that have come are
        // handled before stdin's. Events of earlier connections are dropped.
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Net(id, bytes) if id == self.id => {
                    self.keep(&bytes);
                    return Arrival::Net(bytes.len());
                }
                Event::NetEnd(id, failed) if id == self.id => {
                    self.net_ended = true;
                    self.net_failed |= failed;
                    return Arrival::NetEnd(failed);
                }
                Event::Net(..) | Event::NetEnd(..) => {}
                event => self.pending.push_back(event),
            }
        }
        if stdin && let Some(event) = self.pending.pop_front() {
            return arrival_of_stdin(event);
        }
        if !stdin {
            return arrival_of_net(self.wait_net(), self.net_failed);
        }
        loop {
            match self.events.recv() {
                Ok(Event::Net(id, bytes)) if id == self.id => {
                    self.keep(&bytes);
                    return Arrival::Net(bytes.len());
                }
                Ok(Event::NetEnd(id, failed)) if id == self.id => {
                    self.net_ended = true;
                    self.net_failed |= failed;
                    return Arrival::NetEnd(failed);
                }
                Ok(Event::Net(..) | Event::NetEnd(..)) => {}
                Ok(event) => return arrival_of_stdin(event),
                Err(_) => return Arrival::InputEnd,
            }
        }
    }

    /// Waits for bytes from the socket, keeping them for
    /// [`Link::receive_record`] and stdin events for later, and gives how
    /// many came; `None` once the socket has ended.
    fn wait_net(&mut self) -> Option<usize> {
        if self.net_ended {
            return None;
        }
        if self.reading_here {
            return self.read_here();
        }
        loop {
            match self.events.recv() {
                Ok(Event::Net(id, bytes)) if id == self.id => {
                    self.keep(&bytes);
                    return Some(bytes.len());
                }
                Ok(Event::NetEnd(id, failed)) if id == self.id => {
                    self.net_ended = true;
                    self.net_failed |= failed;
                    return None;
                }
                Ok(Event::Net(..) | Event::NetEnd(..)) => {}
                Ok(event) => self.pending.push_back(event),
                Err(_) => {
                    self.net_ended = true;
                    return None;
                }
            }
        }
    }

    /// One read of the socket on this thread, as the reader thread reads
    /// it: waiting for bytes, and ending at the peer's end, a failed read,
    /// or the stop.
    fn read_here(&mut self) -> Option<usize> {
        self.make_room(READ);
        let stop = self.reader.stop();
        let read = self
            .socket
            .receive_until(&mut self.inbox[self.filled..], &|| stop.passed());
        match read {
            Ok(Some(read)) if read > 0 => {
                self.filled += read;
                Some(read)
            }
            Ok(_) => {
                self.net_ended = true;
                None
            }
            Err(_) => {
                self.net_ended = true;
                self.net_failed = true;
                None
            }
        }
    }

    /// What the socket holds already, read on this thread without waiting
    /// for more; `None` when it holds nothing yet.
    fn read_ready(&mut self) -> Option<Arrival> {
        self.make_room(READ);
        if !self.nonblocking && self.socket.set_nonblocking(true).is_err() {
            return None;
        }
        let read = self.socket.read(&mut self.inbox[self.filled..]);
        if !self.nonblocking {
            let _ = self.socket.set_nonblocking(false);
        }
        match read {
            Ok(0) => {
                self.net_ended = true;
                Some(Arrival::NetEnd(false))
            }
            Ok(read) => {
                self.filled += read;
                Some(Arrival::Net(read))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::TimedOut
                ) =>
            {
                None
            }
            Err(_) => {
                self.net_ended = true;
                self.net_failed = true;
                Some(Arrival::NetEnd(true))
            }
        }
    }

    /// Keeps bytes the reader thread read.
    fn keep(&mut self, bytes: &[u8]) {
        self.make_room(bytes.len());
        self.inbox[self.filled..self.filled + bytes.len()].copy_from_slice(bytes);
        self.filled += bytes.len();
    }

    /// Makes room for `wanted` bytes after what is unread, moving that to
    /// the front of the inbox, which grows only past the most a read takes
    /// and a record.
    fn make_room(&mut self, wanted: usize) {
        if self.taken == self.filled {
            self.taken = 0;
            self.filled = 0;
        }
        if self.inbox.len() - self.filled < wanted && self.taken > 0 {
            self.inbox.copy_within(self.taken..self.filled, 0);
            self.filled -= self.taken;
            self.taken = 0;
        }
        if self.inbox.len() - self.filled < wanted {
            self.inbox.resize(self.filled + wanted, 0);
        }
    }
}

/// What [`Link::wait_net`]'s result says arrived.
fn arrival_of_net(read: Option<usize>, failed: bool) -> Arrival {
    read.map_or(Arrival::NetEnd(failed), Arrival::Net)
}

/// A stdin event as what arrived.
fn arrival_of_stdin(event: Event) -> Arrival {
    match event {
        Event::Input(bytes) => Arrival::Input(bytes),
        _ => Arrival::InputEnd,
    }
}

/// The length of the whole record at the start of `unread`, or of its
/// header alone when the header starts no record; `None` until it has all
/// come. See [`Link::receive_record`].
fn record_len(unread: &[u8]) -> Option<usize> {
    let header = unread.get(..HEADER)?;
    let claimed = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let len = if !(20..=23).contains(&header[0]) || header[1] != 3 || claimed > MAX_RECORD {
        HEADER
    } else {
        HEADER + claimed
    };
    (unread.len() >= len).then_some(len)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use super::super::input::{self, Event};
    use super::super::socket::Socket;
    use super::{Arrival, Link, record_len};

    #[test]
    fn records_are_taken_one_at_a_time_and_headers_that_start_none_at_once() {
        let buffered = [23, 3, 3, 0, 1, 7, 21, 3, 3, 0, 2, 1];
        assert_eq!(record_len(&buffered), Some(6));
        assert_eq!(record_len(&buffered[6..]), None, "half a record waits");
        assert_eq!(record_len(&[21, 3, 3, 0, 2, 1, 0]), Some(7));
        assert_eq!(record_len(&[]), None);
        assert_eq!(record_len(&[22, 3, 1, 0]), None, "half a header");
        assert_eq!(record_len(&[21, 3, 3, 0, 0]), Some(5));
        for (bytes, why) in [
            (&b"GET / HTTP/1.1\r\n"[..], "an HTTP request"),
            (b"Lets print some clear text\n", "text"),
            (&[22, 4, 0, 0, 1, 1], "version 4.0"),
            (&[23, 3, 3, 0x48, 0x01, 0], "over 2^14 + 2048"),
            (&[24, 3, 3, 0, 9], "type 24"),
        ] {
            assert_eq!(record_len(bytes), Some(5), "{why}");
        }
        assert_eq!(
            record_len(&[23, 3, 3, 0x48, 0x00, 0]),
            None,
            "2^14 + 2048 waits"
        );
    }

    /// A connected pair of TCP streams: the peer's end, and the link's.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let peer = TcpStream::connect(listener.local_addr().expect("address")).expect("connects");
        let (socket, _) = listener.accept().expect("accepts");
        (peer, socket)
    }

    /// Runs `body` on a thread, failing the test unless it ends within 60
    /// seconds.
    fn within_a_minute<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(body());
        });
        ended
            .recv_timeout(Duration::from_secs(60))
            .expect("ends within 60 seconds")
    }

    /// A link waiting on its socket alone reads the socket itself; waiting
    /// on stdin as well, it hands out what the socket holds first, then the
    /// stdin kept, and only then starts the reader thread, whose bytes come
    /// the same way.
    #[test]
    fn a_link_reads_its_socket_until_it_must_wait_on_stdin_too() {
        let arrivals = within_a_minute(|| {
            let (mut peer, socket) = connected();
            let reader = socket.try_clone().expect("clones");
            let watcher = socket.try_clone().expect("clones");
            let (events, received) = input::channel();
            std::thread::scope(|scope| {
                let pump = input::pump_socket(scope, 1, Socket::Tcp(reader), events.clone());
                let mut link = Link::new(
                    1,
                    Socket::Tcp(socket),
                    &received,
                    VecDeque::new(),
                    pump,
                    false,
                );
                let mut arrivals = Vec::new();
                peer.write_all(&[23, 3, 3, 0, 2, 1, 2]).expect("writes");
                arrivals.push(link.next(false));
                events
                    .send(Event::Input(b"line\n".to_vec()))
                    .expect("queues");
                peer.write_all(&[21, 3, 3, 0, 1, 2]).expect("writes");
                // The bytes have come once a peek sees them; it waits a tick
                // at a time, the link's read timeout.
                while watcher.peek(&mut [0]).is_err() {}
                arrivals.push(link.next(true));
                arrivals.push(link.next(true));
                assert!(link.reading_here, "nothing waited on both yet");
                peer.write_all(&[23, 3, 3, 0, 1, 9]).expect("writes");
                arrivals.push(link.next(true));
                assert!(!link.reading_here, "the reader thread reads now");
                drop(peer);
                arrivals.push(link.next(true));
                assert!(link.into_pending().is_empty());
                arrivals
            })
        });
        assert_eq!(
            arrivals,
            [
                Arrival::Net(7),
                Arrival::Net(6),
                Arrival::Input(b"line\n".to_vec()),
                Arrival::Net(6),
                Arrival::NetEnd(false),
            ]
        );
    }

    /// A link that reads its socket itself reads what the peer sent and it
    /// never took before the socket closes, so the connection ends in a
    /// close the peer can still write into, not a reset.
    #[test]
    fn a_link_closes_over_unread_bytes_without_a_reset() {
        let mut peer = within_a_minute(|| {
            let (mut peer, socket) = connected();
            let reader = socket.try_clone().expect("clones");
            let watcher = socket.try_clone().expect("clones");
            let (events, received) = input::channel();
            std::thread::scope(|scope| {
                let pump = input::pump_socket(scope, 1, Socket::Tcp(reader), events.clone());
                let link = Link::new(
                    1,
                    Socket::Tcp(socket),
                    &received,
                    VecDeque::new(),
                    pump,
                    false,
                );
                peer.write_all(&[23, 3, 3, 0, 1, 7]).expect("writes");
                while watcher.peek(&mut [0]).is_err() {}
                drop(watcher);
                assert!(link.into_pending().is_empty());
            });
            peer
        });
        assert_eq!(
            peer.write(b"x").map_err(|error| error.kind()),
            Ok(1),
            "the link reset the connection"
        );
    }

    /// A peer that sends and never reads stalls once the channel and the
    /// sockets' buffers are full, and the link still ends.
    #[test]
    fn a_full_channel_stops_reading_the_socket() {
        let sent = within_a_minute(|| {
            let (mut peer, socket) = connected();
            let reader = socket.try_clone().expect("clones");
            let (events, received) = input::channel();
            std::thread::scope(|scope| {
                let pump = input::pump_socket(scope, 1, Socket::Tcp(reader), events.clone());
                let mut link = Link::new(
                    1,
                    Socket::Tcp(socket),
                    &received,
                    VecDeque::new(),
                    pump,
                    false,
                );
                let writer = scope.spawn(move || {
                    peer.set_write_timeout(Some(Duration::from_secs(2)))
                        .expect("timeout");
                    let chunk = vec![b'x'; 1 << 16];
                    let mut sent = 0usize;
                    while sent < 128 << 20 {
                        match peer.write(&chunk) {
                            Ok(written) => sent += written,
                            Err(_) => break,
                        }
                    }
                    (sent, peer)
                });
                // Waiting on stdin too starts the reader thread.
                assert!(matches!(link.next(true), Arrival::Net(_)));
                let (sent, _peer) = writer.join().expect("writer");
                link.into_pending();
                sent
            })
        });
        // The channel holds 256 KiB, the sockets' buffers a few MiB.
        assert!(sent < 64 << 20, "{sent} bytes went in");
    }
}
