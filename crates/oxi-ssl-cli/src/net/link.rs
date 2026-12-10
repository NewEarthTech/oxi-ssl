//! One TLS connection over a socket: the sans-I/O [`Connection`] fed the
//! socket's bytes and stdin's from the event channel, with the byte
//! counts `s_client` prints.

use std::collections::VecDeque;
use std::io::Write;
use std::net::Shutdown;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use oxi_ssl::tls::{Connection, Error, UnixTime};

use super::hello::{Capture, Offer};
use super::input::{Event, StopReading};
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

/// A connection's socket and the events it waits on.
pub struct Link<'e> {
    /// Which connection the socket's events belong to.
    id: u64,
    socket: Socket,
    events: &'e Receiver<Event>,
    /// Stdin events that came while the connection was not reading stdin.
    pending: VecDeque<Event>,
    /// Bytes from the socket that do not yet make a whole record.
    partial: Vec<u8>,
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
    /// When the socket's reader stops.
    stop: Arc<StopReading>,
}

impl<'e> Link<'e> {
    /// A link for connection `id` over `socket`; the socket's bytes come
    /// to `events` from [`super::input::pump_socket`], which stops at
    /// `stop`.
    pub fn new(
        id: u64,
        socket: Socket,
        events: &'e Receiver<Event>,
        pending: VecDeque<Event>,
        stop: Arc<StopReading>,
    ) -> Self {
        Self {
            id,
            socket,
            events,
            pending,
            partial: Vec::new(),
            handshake_read: 0,
            handshake_written: 0,
            written: 0,
            net_ended: false,
            net_failed: false,
            capture: None,
            stop,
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

    /// Has the socket's reader stop at `at` and say the connection ended,
    /// whatever the peer does.
    pub fn stop_reading_at(&self, at: Instant) {
        self.stop.at(at);
    }

    /// The stdin events this link has not handed out, for the next one.
    /// The reader is stopped, and the socket's events taken until it ends:
    /// a reader waiting on a full channel would keep the scope that joins
    /// it from ending. The shutdown wakes a read at once where the system
    /// lets it, and on Windows the reader stops within its tick.
    pub fn into_pending(mut self) -> VecDeque<Event> {
        self.stop.at(Instant::now());
        let _ = self.socket.shutdown(Shutdown::Both);
        while self.wait_net().is_some() {}
        self.pending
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
    /// [`Link::next_record`] takes them, so the bytes it read are counted
    /// as the oracle counts them. What came after its last record waits
    /// for [`Link::next_record`].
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
            let Some(bytes) = self.wait_net() else {
                let result = connection.end_of_input();
                self.flush(connection)?;
                return Err(Failure::Tls(
                    result.err().unwrap_or(Error::ConnectionClosed),
                ));
            };
            self.partial.extend_from_slice(&bytes);
            while connection.is_handshaking() {
                let Some(record) = take_record(&mut self.partial) else {
                    break;
                };
                if let Some(capture) = &mut self.capture {
                    capture.record(&record);
                }
                self.handshake_read += record.len();
                let result = connection.receive(&record, now());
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

    /// Keeps bytes from the socket for [`Link::next_record`].
    pub fn push(&mut self, bytes: &[u8]) {
        self.partial.extend_from_slice(bytes);
    }

    /// The next whole record the socket has given, the bytes that came with
    /// the handshake's last included: after the handshake the commands hand
    /// the connection one record at a time, as the oracle reads them, and
    /// print what each gave before the next.
    ///
    /// A header that starts no record (a type TLS does not define, a
    /// version that is not 3.x, such as the start of an HTTP request, or a
    /// length over 2^14 + 2048) is handed over alone as soon as its five
    /// bytes have come, so the connection refuses it at once, as the oracle
    /// does after reading those five bytes, rather than waiting for a
    /// record that never ends.
    pub fn next_record(&mut self) -> Option<Vec<u8>> {
        take_record(&mut self.partial)
    }

    /// The next bytes from the socket, keeping stdin events for later;
    /// `None` once the socket has ended.
    fn wait_net(&mut self) -> Option<Vec<u8>> {
        if self.net_ended {
            return None;
        }
        loop {
            match self.events.recv() {
                Ok(Event::Net(id, bytes)) if id == self.id => return Some(bytes),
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

    /// The next event for this connection: a stdin event kept earlier,
    /// then whatever comes. Events of earlier connections are dropped.
    /// With `stdin` false, stdin events are kept for later and only the
    /// socket's are handed out.
    pub fn next(&mut self, stdin: bool) -> Event {
        // The socket goes first, as in the oracle's loop: what has come
        // from the peer is handled before the next chunk of stdin.
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Net(id, bytes) if id == self.id => return Event::Net(id, bytes),
                Event::NetEnd(id, failed) if id == self.id => {
                    self.net_ended = true;
                    self.net_failed |= failed;
                    return Event::NetEnd(id, failed);
                }
                Event::Net(..) | Event::NetEnd(..) => {}
                event => self.pending.push_back(event),
            }
        }
        if stdin && let Some(event) = self.pending.pop_front() {
            return event;
        }
        if !stdin {
            return match self.wait_net() {
                Some(bytes) => Event::Net(self.id, bytes),
                None => Event::NetEnd(self.id, self.net_failed),
            };
        }
        loop {
            match self.events.recv() {
                Ok(Event::Net(id, bytes)) if id == self.id => return Event::Net(id, bytes),
                Ok(Event::NetEnd(id, failed)) if id == self.id => {
                    self.net_ended = true;
                    self.net_failed |= failed;
                    return Event::NetEnd(id, failed);
                }
                Ok(Event::Net(..) | Event::NetEnd(..)) => {}
                Ok(event) => return event,
                Err(_) => return Event::InputEnd,
            }
        }
    }
}

/// The whole record at the start of `buffered`, taken out of it, or its
/// header alone when the header starts no record; see
/// [`Link::next_record`].
fn take_record(buffered: &mut Vec<u8>) -> Option<Vec<u8>> {
    let header = buffered.get(..HEADER)?;
    let claimed = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let len = if !(20..=23).contains(&header[0]) || header[1] != 3 || claimed > MAX_RECORD {
        HEADER
    } else {
        HEADER + claimed
    };
    (buffered.len() >= len).then(|| buffered.drain(..len).collect())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::input::{self, StopReading};
    use super::super::socket::Socket;
    use super::{Link, take_record};

    #[test]
    fn records_are_taken_one_at_a_time_and_headers_that_start_none_at_once() {
        let mut buffered = vec![23, 3, 3, 0, 1, 7, 21, 3, 3, 0, 2, 1];
        assert_eq!(take_record(&mut buffered), Some(vec![23, 3, 3, 0, 1, 7]));
        assert_eq!(take_record(&mut buffered), None, "half a record waits");
        buffered.push(0);
        assert_eq!(take_record(&mut buffered), Some(vec![21, 3, 3, 0, 2, 1, 0]));
        assert_eq!(take_record(&mut buffered), None);
        assert_eq!(take_record(&mut vec![22, 3, 1, 0]), None, "half a header");
        assert_eq!(
            take_record(&mut vec![21, 3, 3, 0, 0]),
            Some(vec![21, 3, 3, 0, 0])
        );
        for (bytes, why) in [
            (&b"GET / HTTP/1.1\r\n"[..], "an HTTP request"),
            (b"Lets print some clear text\n", "text"),
            (&[22, 4, 0, 0, 1, 1], "version 4.0"),
            (&[23, 3, 3, 0x48, 0x01, 0], "over 2^14 + 2048"),
            (&[24, 3, 3, 0, 9], "type 24"),
        ] {
            let mut buffered = bytes.to_vec();
            assert_eq!(
                take_record(&mut buffered).as_deref(),
                Some(&bytes[..5]),
                "{why}"
            );
            assert_eq!(buffered, bytes[5..], "{why}");
        }
        let mut longest = vec![23, 3, 3, 0x48, 0x00, 0];
        assert_eq!(take_record(&mut longest), None, "2^14 + 2048 waits");
    }

    /// A peer that sends and never reads stalls once the channel and the
    /// sockets' buffers are full, and the link still ends.
    #[test]
    fn a_full_channel_stops_reading_the_socket() {
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
            let address = listener.local_addr().expect("address");
            let mut peer = TcpStream::connect(address).expect("connects");
            let (socket, _) = listener.accept().expect("accepts");
            let reader = socket.try_clone().expect("clones");
            let (events, received) = input::channel();
            let stop = Arc::new(StopReading::default());
            let sent = std::thread::scope(|scope| {
                input::pump_socket(
                    scope,
                    1,
                    Socket::Tcp(reader),
                    events.clone(),
                    Arc::clone(&stop),
                );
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
                Link::new(1, Socket::Tcp(socket), &received, VecDeque::new(), stop).into_pending();
                sent
            });
            let _ = done.send(sent);
        });
        let sent = ended
            .recv_timeout(Duration::from_secs(60))
            .expect("the link ends within 60 seconds");
        // The channel holds some 70 KiB, the sockets' buffers a few MiB.
        assert!(sent < 64 << 20, "{sent} bytes went in");
    }
}
