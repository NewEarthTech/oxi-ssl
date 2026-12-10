//! The streams `s_client` and `s_server` speak TLS over: a TCP connection,
//! or a Unix-domain socket (`-unix`) where the system has them, either one
//! blocking or, under `-nbio`, non-blocking.
//!
//! A non-blocking socket hands back [`std::io::ErrorKind::WouldBlock`]
//! where a blocking one would wait. The TLS connection is sans-I/O (ADR
//! 0009), so it takes whatever bytes a read gives and leaves what it wrote
//! until the socket takes it: [`Socket::send_all`] retries a write the
//! socket refused, and the reader of [`super::input::pump_socket`] retries
//! a read, each after a short pause, as std has no `poll`.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

/// The longest pause between two tries of a non-blocking read or write.
const MOST_PAUSE: Duration = Duration::from_millis(5);

/// A connected stream.
#[derive(Debug)]
pub enum Socket {
    /// A TCP connection.
    Tcp(TcpStream),
    /// A Unix-domain socket.
    #[cfg(unix)]
    Unix(UnixStream),
}

impl Socket {
    /// Another handle on the same stream, for the thread that reads it.
    ///
    /// # Errors
    ///
    /// When the system refuses a second descriptor.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(match self {
            Self::Tcp(stream) => Self::Tcp(stream.try_clone()?),
            #[cfg(unix)]
            Self::Unix(stream) => Self::Unix(stream.try_clone()?),
        })
    }

    /// Shuts the stream down in `how`.
    ///
    /// # Errors
    ///
    /// When the stream is no longer connected.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.shutdown(how),
            #[cfg(unix)]
            Self::Unix(stream) => stream.shutdown(how),
        }
    }

    /// Makes the stream non-blocking, for `-nbio`.
    ///
    /// # Errors
    ///
    /// When the system refuses.
    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_nonblocking(on),
            #[cfg(unix)]
            Self::Unix(stream) => stream.set_nonblocking(on),
        }
    }

    /// Sets how long a read may wait, `None` for ever.
    ///
    /// # Errors
    ///
    /// When the system refuses.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_read_timeout(timeout),
            #[cfg(unix)]
            Self::Unix(stream) => stream.set_read_timeout(timeout),
        }
    }

    /// The peer's address, as `s_client` names it in `Connecting to`; none
    /// for a Unix-domain socket.
    pub fn peer_ip(&self) -> Option<std::net::IpAddr> {
        match self {
            Self::Tcp(stream) => stream.peer_addr().ok().map(|address| address.ip()),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }

    /// Writes all of `bytes`, waiting out a non-blocking socket's refusals.
    ///
    /// # Errors
    ///
    /// When the stream fails.
    pub fn send_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        let mut pause = Pause::default();
        while !bytes.is_empty() {
            match self.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => {
                    bytes = bytes.get(written..).unwrap_or_default();
                    pause = Pause::default();
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => pause.wait(),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Reads into `buffer`, waiting out a non-blocking socket's refusals
    /// and interruptions: 0 at the end of the stream.
    ///
    /// # Errors
    ///
    /// When the stream fails.
    pub fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut pause = Pause::default();
        loop {
            match self.read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => pause.wait(),
                result => return result,
            }
        }
    }

    /// Reads into `buffer` as [`Socket::receive`] does, unless `stopped`
    /// says so before a read: `None` then. A read the socket's read timeout
    /// ends (`WouldBlock` on Unix, `TimedOut` on Windows) is tried again
    /// once `stopped` is asked anew.
    ///
    /// # Errors
    ///
    /// When the stream fails.
    pub fn receive_until(
        &mut self,
        buffer: &mut [u8],
        stopped: &dyn Fn() -> bool,
    ) -> io::Result<Option<usize>> {
        let mut pause = Pause::default();
        loop {
            if stopped() {
                return Ok(None);
            }
            match self.read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => pause.wait(),
                result => return result.map(Some),
            }
        }
    }

    /// The descriptor `s_client` prints in `CONNECTED(...)`.
    pub fn descriptor(&self) -> u64 {
        descriptor(self)
    }
}

#[cfg(unix)]
fn descriptor(socket: &Socket) -> u64 {
    use std::os::fd::AsRawFd;
    let fd = match socket {
        Socket::Tcp(stream) => stream.as_raw_fd(),
        Socket::Unix(stream) => stream.as_raw_fd(),
    };
    u64::try_from(fd).unwrap_or(0)
}

#[cfg(windows)]
fn descriptor(socket: &Socket) -> u64 {
    use std::os::windows::io::AsRawSocket;
    match socket {
        Socket::Tcp(stream) => stream.as_raw_socket(),
    }
}

#[cfg(not(any(unix, windows)))]
fn descriptor(_socket: &Socket) -> u64 {
    0
}

/// A growing pause between the tries of a non-blocking read or write.
#[derive(Default)]
struct Pause(u32);

impl Pause {
    fn wait(&mut self) {
        self.0 = (self.0 + 1).min(5);
        std::thread::sleep(MOST_PAUSE.min(Duration::from_millis(u64::from(self.0))));
    }
}

impl Read for Socket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buffer),
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(buffer),
        }
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(bytes),
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
        }
    }
}

/// A listening socket.
#[derive(Debug)]
pub enum Listener {
    /// A TCP listener.
    Tcp(TcpListener),
    /// A Unix-domain listener.
    #[cfg(unix)]
    Unix(UnixListener),
}

impl Listener {
    /// The next connection.
    ///
    /// # Errors
    ///
    /// What accept(2) hands out.
    pub fn accept(&self) -> io::Result<Socket> {
        Ok(match self {
            Self::Tcp(listener) => Socket::Tcp(listener.accept()?.0),
            #[cfg(unix)]
            Self::Unix(listener) => Socket::Unix(listener.accept()?.0),
        })
    }

    /// The TCP address listened on; none for a Unix-domain socket.
    pub fn local_addr(&self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr().ok(),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }
}
