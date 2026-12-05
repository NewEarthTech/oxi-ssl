//! A blocking TLS stream over any `Read + Write` transport, such as a
//! `TcpStream` (ADR 0009). It drives a [`Connection`] with the operating
//! system's generator and clock, and is the one place in this crate that
//! does I/O.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use oxi_ssl_rand::SystemRng;

use crate::{ClientConfig, Connection, Error, ServerConfig, UnixTime};

/// The most bytes read from the transport at a time: one whole record.
const READ_CHUNK: usize = 5 + (1 << 14) + 256;

/// A TLS connection over a blocking transport.
///
/// [`Stream::connect`] and [`Stream::accept`] return once the handshake
/// is done. Reading returns 0 once the peer has sent `close_notify`; a
/// transport that ends without one is an
/// [`io::ErrorKind::UnexpectedEof`] error.
#[derive(Debug)]
pub struct Stream<S: Read + Write> {
    connection: Connection,
    transport: S,
    buffer: Box<[u8]>,
}

fn to_io(error: Error) -> io::Error {
    match error {
        Error::ConnectionClosed | Error::TruncatedRecord => {
            io::Error::new(io::ErrorKind::UnexpectedEof, error)
        }
        _ => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}

/// The system clock, as seconds since the Unix epoch.
fn now() -> UnixTime {
    UnixTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
}

impl<S: Read + Write> Stream<S> {
    /// Runs a client handshake over `transport`.
    ///
    /// # Errors
    ///
    /// The transport's errors, and the handshake's as
    /// [`io::ErrorKind::InvalidData`] wrapping an [`Error`].
    pub fn connect(config: Arc<ClientConfig>, transport: S) -> io::Result<Self> {
        let connection = Connection::client(config, Box::new(SystemRng), now()).map_err(to_io)?;
        Self::handshake(connection, transport)
    }

    /// Runs a server handshake over `transport`.
    ///
    /// # Errors
    ///
    /// As for [`Stream::connect`].
    pub fn accept(config: Arc<ServerConfig>, transport: S) -> io::Result<Self> {
        Self::handshake(Connection::server(config, Box::new(SystemRng)), transport)
    }

    fn handshake(connection: Connection, transport: S) -> io::Result<Self> {
        let mut stream = Self {
            connection,
            transport,
            buffer: vec![0; READ_CHUNK].into_boxed_slice(),
        };
        stream.write_output()?;
        while stream.connection.is_handshaking() {
            stream.read_more()?;
        }
        Ok(stream)
    }

    /// The connection, for what the handshake negotiated.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// The connection, to read a server's 0-RTT data or to ask a client
    /// for a certificate; send what it writes with
    /// [`flush`](Write::flush).
    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }

    /// The transport.
    pub fn get_ref(&self) -> &S {
        &self.transport
    }

    /// Sends a KeyUpdate; see [`Connection::update_keys`].
    ///
    /// # Errors
    ///
    /// As for [`Stream::connect`].
    pub fn update_keys(&mut self, request_peer: bool) -> io::Result<()> {
        let result = self.connection.update_keys(request_peer);
        self.write_output()?;
        result.map_err(to_io)
    }

    /// Sends `close_notify`; see [`Connection::close`].
    ///
    /// # Errors
    ///
    /// As for [`Stream::connect`].
    pub fn close(&mut self) -> io::Result<()> {
        let result = self.connection.close();
        self.write_output()?;
        result.map_err(to_io)
    }

    /// Reads from the transport once and hands the bytes to the
    /// connection, then sends whatever it answers, an alert included.
    fn read_more(&mut self) -> io::Result<()> {
        let read = self.transport.read(&mut self.buffer)?;
        let result = if read == 0 {
            self.connection.end_of_input()
        } else {
            self.connection.receive(&self.buffer[..read], now())
        };
        self.write_output()?;
        result.map_err(to_io)
    }

    fn write_output(&mut self) -> io::Result<()> {
        let output = self.connection.take_output();
        if !output.is_empty() {
            self.transport.write_all(&output)?;
            self.transport.flush()?;
        }
        Ok(())
    }
}

impl<S: Read + Write> Read for Stream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let copied = self.connection.read(buf);
            if copied > 0 {
                return Ok(copied);
            }
            if self.connection.peer_closed() {
                return Ok(0);
            }
            self.read_more()?;
        }
    }
}

impl<S: Read + Write> Write for Stream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = self.connection.send(buf);
        self.write_output()?;
        result.map_err(to_io).map(|()| buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.write_output()?;
        self.transport.flush()
    }
}
