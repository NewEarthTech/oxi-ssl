//! Where `s_client` connects and `s_server` listens: `host:port` as the
//! oracle reads it, the name `s_client` sends in `server_name`, the
//! address family `-4` and `-6` hold it to, and the sockets, TCP or, with
//! `-unix`, Unix-domain.

use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};

use super::socket::{Listener, Socket};

/// The address family `-4` or `-6` asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Family {
    /// Either.
    #[default]
    Any,
    /// IPv4 alone (`-4`).
    V4,
    /// IPv6 alone (`-6`).
    V6,
}

impl Family {
    fn takes(self, address: &SocketAddr) -> bool {
        match self {
            Self::Any => true,
            Self::V4 => address.is_ipv4(),
            Self::V6 => address.is_ipv6(),
        }
    }
}

/// The port both commands use when none is given.
pub const DEFAULT_PORT: &str = "4433";

/// A host and a port as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPort {
    /// The host: a name, an IPv4 address, or an IPv6 address without its
    /// brackets; empty for any.
    pub host: String,
    /// The port, as given.
    pub port: String,
}

impl HostPort {
    /// `host:port`, `[v6]:port`, or `host` alone, whose port is
    /// [`DEFAULT_PORT`]; `None` for a value that is not text.
    pub fn parse(value: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(value).ok()?;
        if let Some(rest) = text.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            let port = match after.strip_prefix(':') {
                Some(port) => port,
                None if after.is_empty() => DEFAULT_PORT,
                None => return None,
            };
            return Some(Self {
                host: host.to_string(),
                port: port.to_string(),
            });
        }
        let (host, port) = match text.rsplit_once(':') {
            // An IPv6 address without brackets has more than one colon.
            Some((host, _)) if host.contains(':') => (text, DEFAULT_PORT),
            Some((host, port)) => (host, port),
            None => (text, DEFAULT_PORT),
        };
        Some(Self {
            host: host.to_string(),
            port: port.to_string(),
        })
    }

    /// The name a client sends in `server_name` by default: the host when
    /// it is a DNS name, and none for an address.
    pub fn sni(&self) -> Option<&str> {
        (!self.host.is_empty() && self.host.parse::<IpAddr>().is_err()).then_some(&self.host)
    }

    /// The addresses the host and port resolve to.
    fn addresses(&self) -> std::io::Result<Vec<SocketAddr>> {
        let port: u16 = self
            .port
            .parse()
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let host = if self.host.is_empty() {
            "localhost"
        } else {
            &self.host
        };
        Ok((host, port).to_socket_addrs()?.collect())
    }
}

/// Why a connection did not open, with the `errno` the oracle prints.
#[derive(Debug)]
pub struct ConnectError {
    /// The system's error number: 22 (`EINVAL`), as the oracle prints it,
    /// when the name does not resolve.
    pub errno: i32,
}

/// Connects to the first address of `family` that `target` resolves to
/// and that takes a connection.
///
/// # Errors
///
/// The error number of the last address tried, 22 when the name does not
/// resolve, and 0 when it resolves to no address of `family`, as the
/// oracle prints them.
pub fn connect(target: &HostPort, family: Family) -> Result<Socket, ConnectError> {
    let addresses = target.addresses().map_err(|_| ConnectError { errno: 22 })?;
    let mut last = if addresses.is_empty() {
        ConnectError { errno: 22 }
    } else {
        ConnectError { errno: 0 }
    };
    for address in addresses
        .into_iter()
        .filter(|address| family.takes(address))
    {
        match TcpStream::connect(address) {
            Ok(stream) => return Ok(Socket::Tcp(stream)),
            Err(error) => {
                last = ConnectError {
                    errno: error.raw_os_error().unwrap_or(0),
                };
            }
        }
    }
    Err(last)
}

/// Connects to the Unix-domain socket at `path` (`-unix`).
///
/// # Errors
///
/// The system's error number; on a system without Unix-domain sockets,
/// that of an unsupported operation.
pub fn connect_unix(path: &std::path::Path) -> Result<Socket, ConnectError> {
    unix_stream(path).map_err(|error| ConnectError {
        errno: error.raw_os_error().unwrap_or(0),
    })
}

#[cfg(unix)]
fn unix_stream(path: &std::path::Path) -> std::io::Result<Socket> {
    std::os::unix::net::UnixStream::connect(path).map(Socket::Unix)
}

#[cfg(not(unix))]
fn unix_stream(_path: &std::path::Path) -> std::io::Result<Socket> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Every address, where `s_server` listens with no host: IPv6's, which
/// takes IPv4 clients too where the system makes it dual-stack, as Linux
/// and macOS do by default. Windows makes it IPv6 alone, which would refuse
/// `127.0.0.1`, so there it is IPv4's.
#[cfg(not(windows))]
const ANY: &str = "::";
#[cfg(windows)]
const ANY: &str = "0.0.0.0";

/// A listener on `target`: with no host, on every address of `family`,
/// and for either family IPv6's or IPv4's as the system takes clients of
/// both, else IPv4's when that does not bind; with a host, on the first
/// address of `family` it resolves to.
///
/// # Errors
///
/// When the address does not resolve, resolves to none of `family`, or
/// does not bind.
pub fn listen(target: &HostPort, family: Family) -> std::io::Result<Listener> {
    let port: u16 = target
        .port
        .parse()
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    if target.host.is_empty() || target.host == "*" {
        let listener = match family {
            Family::Any => {
                TcpListener::bind((ANY, port)).or_else(|_| TcpListener::bind(("0.0.0.0", port)))
            }
            Family::V4 => TcpListener::bind(("0.0.0.0", port)),
            Family::V6 => TcpListener::bind(("::", port)),
        };
        return listener.map(Listener::Tcp);
    }
    let address = (target.host.as_str(), port)
        .to_socket_addrs()?
        .find(|address| family.takes(address))
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))?;
    TcpListener::bind(address).map(Listener::Tcp)
}

/// A listener on the Unix-domain socket `path` (`-unix`), with whatever is
/// at `path` removed first under `-unlink`.
///
/// # Errors
///
/// When the socket does not bind, or the system has no Unix-domain
/// sockets.
pub fn listen_unix(path: &std::path::Path, unlink: bool) -> std::io::Result<Listener> {
    if unlink {
        let _ = std::fs::remove_file(path);
    }
    unix_listener(path)
}

#[cfg(unix)]
fn unix_listener(path: &std::path::Path) -> std::io::Result<Listener> {
    std::os::unix::net::UnixListener::bind(path).map(Listener::Unix)
}

#[cfg(not(unix))]
fn unix_listener(_path: &std::path::Path) -> std::io::Result<Listener> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::{Family, HostPort, listen};

    #[test]
    fn the_default_listener_takes_ipv4_clients() {
        let listener = listen(
            &HostPort {
                host: String::new(),
                port: "0".to_string(),
            },
            Family::Any,
        )
        .expect("listens");
        let port = listener.local_addr().expect("address").port();
        let client = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            std::time::Duration::from_secs(30),
        );
        assert!(client.is_ok(), "{client:?}");
    }

    fn parsed(value: &str) -> Option<(String, String)> {
        HostPort::parse(value.as_bytes()).map(|hp| (hp.host, hp.port))
    }

    #[test]
    fn host_and_port_forms() {
        let pair = |h: &str, p: &str| Some((h.to_string(), p.to_string()));
        assert_eq!(parsed("example.com:443"), pair("example.com", "443"));
        assert_eq!(parsed("example.com"), pair("example.com", "4433"));
        assert_eq!(parsed("[::1]:443"), pair("::1", "443"));
        assert_eq!(parsed("::1"), pair("::1", "4433"));
        assert_eq!(parsed(":443"), pair("", "443"));
    }

    #[test]
    fn only_names_are_sent_as_server_names() {
        let sni = |value: &str| {
            HostPort::parse(value.as_bytes()).and_then(|hp| hp.sni().map(String::from))
        };
        assert_eq!(sni("example.com:443").as_deref(), Some("example.com"));
        assert_eq!(sni("127.0.0.1:443"), None);
        assert_eq!(sni("[::1]:443"), None);
    }
}
