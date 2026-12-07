//! Where `s_client` connects and `s_server` listens: `host:port` as the
//! oracle reads it, the name `s_client` sends in `server_name`, and the
//! sockets.

use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};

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

/// Connects to the first address `target` resolves to that takes a
/// connection.
///
/// # Errors
///
/// The error number of the last address tried, or 22 when the name does
/// not resolve.
pub fn connect(target: &HostPort) -> Result<TcpStream, ConnectError> {
    let addresses = target.addresses().map_err(|_| ConnectError { errno: 22 })?;
    let mut last = ConnectError { errno: 22 };
    for address in addresses {
        match TcpStream::connect(address) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                last = ConnectError {
                    errno: error.raw_os_error().unwrap_or(0),
                };
            }
        }
    }
    Err(last)
}

/// Every address, where `s_server` listens with no host: IPv6's, which
/// takes IPv4 clients too where the system makes it dual-stack, as Linux
/// and macOS do by default. Windows makes it IPv6 alone, which would refuse
/// `127.0.0.1`, so there it is IPv4's.
#[cfg(not(windows))]
const ANY: &str = "::";
#[cfg(windows)]
const ANY: &str = "0.0.0.0";

/// A listener on `target`: on every address when the host is empty, IPv6's
/// or IPv4's as the system takes clients of both, else IPv4's when that
/// does not bind.
///
/// # Errors
///
/// When the address does not resolve or bind.
pub fn listen(target: &HostPort) -> std::io::Result<TcpListener> {
    let port: u16 = target
        .port
        .parse()
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    if target.host.is_empty() || target.host == "*" {
        return TcpListener::bind((ANY, port)).or_else(|_| TcpListener::bind(("0.0.0.0", port)));
    }
    TcpListener::bind((target.host.as_str(), port))
}

#[cfg(test)]
mod tests {
    use super::{HostPort, listen};

    #[test]
    fn the_default_listener_takes_ipv4_clients() {
        let listener = listen(&HostPort {
            host: String::new(),
            port: "0".to_string(),
        })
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
