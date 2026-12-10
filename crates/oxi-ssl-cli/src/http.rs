//! HTTP/1.0 as OCSP uses it (RFC 6960 appendix A): the client `ocsp -url`
//! and `-host` post a request with, over TLS to an `https` responder, and
//! the server `ocsp -port` reads requests with and answers on.
//!
//! What both oracles send and take is the reference
//! (docs/research/cli-ocsp.md). The server faces any client, so every read
//! is bounded: a line holds at most [`MAX_LINE`] bytes, a request is one
//! BER element of at most [`MAX_REQUEST`] bytes, headers are read one line
//! at a time and dropped, and the whole request must arrive before a
//! deadline. The client reads lines of at most [`MAX_RESPONSE_LINE`] bytes
//! and a response of at most [`MAX_RESPONSE`]. `verify -crl_download`'s
//! GET ([`fetch`]) reads a status line and at most [`MAX_ANSWER_HEADERS`]
//! header lines of at most [`MAX_ANSWER_LINE`] bytes each, and a CRL of
//! at most the size it is given. Nothing a peer sends makes memory grow
//! past those bounds.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxi_ssl::tls::{CertificateVerifier, ClientConfig, Stream, UnixTime};
use oxi_ssl::x509::Certificate;

use crate::net::plain::Plain;
use crate::net::proxy;

/// The longest line the server reads, its line end included: one byte less
/// than both oracles' 2,048, at which they refuse a line.
pub const MAX_LINE: usize = 2047;
/// The longest line of a response the client reads, its line end included,
/// as both oracles: they refuse one of 8,191 bytes.
pub const MAX_RESPONSE_LINE: usize = 8190;
/// The most DER the client takes in a response, as both oracles: 100 KiB.
pub const MAX_RESPONSE: usize = 102_400;
/// The most DER the server takes in a request: 1 MiB, what
/// `oxi_ssl::ocsp::Limits` reads by default.
pub const MAX_REQUEST: usize = 1 << 20;
/// How long the server waits for a whole request when `-timeout` sets no
/// time. Both oracles wait for ever, so one silent client stops them.
pub const REQUEST_TIME: Duration = Duration::from_secs(30);
/// How long a server reads on after its answer, waiting for the client to
/// close: closing with input unread resets the connection, and on Windows
/// the reset discards the answer before the client reads it.
pub const LINGER: Duration = Duration::from_secs(1);
/// The most a server reads on after its answer: what is left of a request
/// refused unread, a line or a body of [`MAX_REQUEST`] bytes, fits.
pub const LINGER_BYTES: u64 = 2 * MAX_REQUEST as u64;
/// How deep the indefinite lengths of a request may nest, as deep as
/// `oxi_ssl::ocsp` reads them.
pub const MAX_DEPTH: usize = 32;
/// The bytes of the response that tells a client its request was
/// malformed: OCSPResponse { responseStatus malformedRequest }.
pub const MALFORMED: [u8; 5] = [0x30, 0x03, 0x0a, 0x01, 0x01];

/// Where `-url` points: `http://` or `https://`, a host, a port, and a path
/// with its query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    /// Whether the scheme is `https`.
    pub tls: bool,
    /// The host, an IPv6 address without its brackets.
    pub host: String,
    /// The port: given, or 80 for `http` and 443 for `https`.
    pub port: u16,
    /// The path and query, `/` when the URL has none.
    pub path: String,
}

impl Url {
    /// A URL as both oracles read `-url`: an optional `http://` or
    /// `https://` (lowercase), user information and a fragment dropped, a
    /// query kept in the path, an IPv6 host in brackets, and a port of at
    /// most 65,535 digits' worth of value; `None` for anything else. A CR,
    /// LF or NUL stays in it: the request writers refuse it, as both
    /// oracles do.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(text).ok()?;
        let (tls, rest) = match text.split_once("://") {
            Some(("http", rest)) => (false, rest),
            Some(("https", rest)) => (true, rest),
            Some(_) => return None,
            None => (false, text),
        };
        let rest = rest.split('#').next().unwrap_or_default();
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(split);
        let path = match path.chars().next() {
            None => "/".to_string(),
            Some('?') => format!("/{path}"),
            Some(_) => path.to_string(),
        };
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let default = if tls { 443 } else { 80 };
        let (host, port) = split_host(authority, default)?;
        Some(Self {
            tls,
            host,
            port,
            path,
        })
    }

    /// The `Host` header both oracles send for a `-url`: the host alone,
    /// an IPv6 address in brackets.
    pub fn host_header(&self) -> String {
        bracketed(&self.host)
    }
}

/// `host`, in brackets when it is an IPv6 address.
fn bracketed(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// `host[:port]` or `[v6][:port]`, with `default` for a port left out; an
/// empty port, one that is not decimal digits, or one past 65,535 is
/// refused.
pub fn split_host(authority: &str, default: u16) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        match after {
            "" => (host, None),
            after => (host, Some(after.strip_prefix(':')?)),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        None => default,
        Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            digits.parse().ok()?
        }
        Some(_) => return None,
    };
    Some((host.to_string(), port))
}

/// Where requests go through a proxy, as both oracles take it: the proxy
/// given (`ocsp -proxy`), else `http_proxy`, else `HTTP_PROXY` (for an
/// `https` request, `https_proxy`, else `HTTPS_PROXY`); and the hosts that
/// go direct, given (`ocsp -no_proxy`), else `no_proxy`, else `NO_PROXY`.
/// An empty variable counts as unset.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Proxy {
    proxy: Option<String>,
    no_proxy: Option<String>,
}

/// Shows the proxy without the user information it may carry.
impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("proxy", &self.proxy.as_deref().map(hide_userinfo))
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

impl Proxy {
    /// The settings `proxy` and `no_proxy` give, the environment's where
    /// they give none.
    pub fn new(proxy: Option<&[u8]>, no_proxy: Option<&[u8]>) -> Self {
        Self::with_variables(proxy, no_proxy, ["http_proxy", "HTTP_PROXY"])
    }

    /// As [`Proxy::new`], for an `https` request: the proxy not given
    /// comes from `https_proxy`, else `HTTPS_PROXY`.
    pub fn https(proxy: Option<&[u8]>, no_proxy: Option<&[u8]>) -> Self {
        Self::with_variables(proxy, no_proxy, ["https_proxy", "HTTPS_PROXY"])
    }

    fn with_variables(proxy: Option<&[u8]>, no_proxy: Option<&[u8]>, names: [&str; 2]) -> Self {
        let given = |value: &[u8]| String::from_utf8_lossy(value).into_owned();
        let from_env = |names: [&str; 2]| {
            names
                .iter()
                .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        };
        Self {
            proxy: proxy.map(given).or_else(|| from_env(names)),
            no_proxy: no_proxy
                .map(given)
                .or_else(|| from_env(["no_proxy", "NO_PROXY"])),
        }
    }

    /// The proxy's host and port for a request to `host` (an IPv6
    /// address without brackets): none without a proxy, or when the
    /// direct list names `host` exactly, case and all, among names parted
    /// by commas, spaces or tabs. The proxy's scheme, user information
    /// and path are dropped, and its port is 80 unless given, 443 for
    /// `https://`; both oracles speak plain HTTP to it either way.
    pub fn for_host(&self, host: &str) -> Option<(String, u16)> {
        let proxy = self.proxy.as_deref()?;
        if self.no_proxy.as_deref().is_some_and(|list| {
            list.split([',', ' ', '\t'])
                .any(|entry| !entry.is_empty() && entry == host)
        }) {
            return None;
        }
        let (tls, rest) = match proxy.split_once("://") {
            Some((scheme, rest)) => (scheme == "https", rest),
            None => (false, proxy),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let authority = authority.rsplit('@').next().unwrap_or_default();
        split_host(authority, if tls { 443 } else { 80 })
    }
}

/// `url` with everything between its scheme and its last `@` shown as
/// `****`: the user information, and the rest of a password that holds a
/// `/`, `?` or `#`, which would otherwise end the authority early.
pub fn hide_userinfo(url: &str) -> String {
    let start = url.find("://").map_or(0, |at| at + 3);
    let (scheme, rest) = url.split_at_checked(start).unwrap_or(("", url));
    match rest.rsplit_once('@') {
        Some((_, host)) => format!("{scheme}****@{host}"),
        None => url.to_string(),
    }
}

/// Why a request got no response.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientError {
    /// The responder did not take the connection in time.
    Connect,
    /// Sending the request or reading the response failed or ran out of
    /// time.
    Io,
    /// The response is not an HTTP 200 carrying one DER OCSP response.
    Malformed(&'static str),
    /// The server's first bytes over TLS start no TLS record, as from a
    /// server that speaks plain HTTP.
    NotTls,
    /// The proxy refused to open a tunnel, and why, as the oracles say it
    /// after `HTTP CONNECT failed, `.
    TunnelRefused(Vec<u8>),
    /// The proxy said nothing to a `CONNECT` before the time ran out or it
    /// closed the connection, which both oracles report as a timeout.
    TunnelSilent,
}

impl From<io::Error> for ClientError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// One request to send: where, through which proxy, and with what headers.
#[derive(Clone, Debug)]
pub struct Post<'a> {
    /// The responder's host, without brackets.
    pub host: &'a str,
    /// The responder's port.
    pub port: u16,
    /// The path and query on the request line.
    pub path: &'a str,
    /// The `Host` header, unless `headers` names one.
    pub host_header: &'a str,
    /// `-header` names and values, in order.
    pub headers: &'a [(Vec<u8>, Vec<u8>)],
    /// The proxy's host and port, when one is used: the request line then
    /// names the responder in full.
    pub proxy: Option<(String, u16)>,
    /// `-timeout`: how long connecting and the whole exchange may take.
    pub timeout: Option<Duration>,
}

impl Post<'_> {
    /// The request's head and body as both oracles write them.
    ///
    /// # Errors
    ///
    /// [`ClientError::Malformed`] when the path, the `Host` header, or a
    /// header's name or value holds a CR, LF or NUL.
    pub fn message(&self, body: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.compose(body, self.proxy.is_some())
    }

    /// The request, its line naming the responder in full when `absolute`.
    fn compose(&self, body: &[u8], absolute: bool) -> Result<Vec<u8>, ClientError> {
        let mut head = Head::request("POST", self.host, self.port, self.path, absolute)?;
        for (name, value) in self.headers {
            head.header(name, value)?;
        }
        if !self
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(b"host"))
        {
            head.header(b"Host", self.host_header.as_bytes())?;
        }
        head.header(b"Content-Type", b"application/ocsp-request")?;
        head.header(b"Content-Length", body.len().to_string().as_bytes())?;
        let mut out = head.end();
        out.extend_from_slice(body);
        Ok(out)
    }

    /// Posts `body` and returns the DER of the OCSP response.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the request cannot be written ([`Post::message`]),
    /// no connection opens, the exchange fails or runs past `timeout`, or
    /// the response breaks [`read_response`]'s rules.
    pub fn send(&self, body: &[u8]) -> Result<Vec<u8>, ClientError> {
        let message = self.message(body)?;
        let deadline = self.timeout.map(|timeout| Instant::now() + timeout);
        let (host, port) = match &self.proxy {
            Some((host, port)) => (host.as_str(), *port),
            None => (self.host, self.port),
        };
        let mut stream = connect(host, port, deadline)?;
        let mut timed = Timed {
            stream: &mut stream,
            deadline,
        };
        timed.write_all(&message)?;
        read_response(&mut timed)
    }
}

impl Post<'_> {
    /// Posts `body` over TLS, as both oracles post to an `https`
    /// responder, and returns the DER of the OCSP response: the request and
    /// the response as over plain HTTP, after a handshake whose ClientHello
    /// names the host unless it is an IP address. The responder's
    /// certificate is not checked, as the oracles do not check it (a
    /// self-signed certificate long expired is taken), since the response
    /// carries its own signature, which the command verifies
    /// (docs/research/cli-ocsp.md, "HTTPS"). Through a proxy, the TLS runs
    /// in a tunnel (`tunnel`), and the request in it names the path, as
    /// to the responder itself. Everything ends by `timeout`, as over HTTP;
    /// through a proxy, opening the tunnel does, and then the rest, from
    /// when it opens.
    ///
    /// # Errors
    ///
    /// As for [`Post::send`], a failed handshake among them, which is
    /// [`ClientError::NotTls`] when the server's first bytes start no TLS
    /// record, and the proxy's refusal or silence (`tunnel`).
    pub fn send_tls(&self, body: &[u8]) -> Result<Vec<u8>, ClientError> {
        let message = self.compose(body, false)?;
        let deadline = self.timeout.map(|timeout| Instant::now() + timeout);
        let mut tcp = match &self.proxy {
            Some((host, port)) => connect(host, *port, deadline)?,
            None => connect(self.host, self.port, deadline)?,
        };
        let mut transport = Timed {
            stream: &mut tcp,
            deadline,
        };
        if self.proxy.is_some() {
            tunnel(&mut transport, self.host, self.port)?;
            // Both oracles give the handshake and the exchange in the
            // tunnel a `-timeout` of their own, once the proxy's answer
            // ended in time: headers still coming at the deadline fail.
            let now = Instant::now();
            if transport.deadline.is_some_and(|deadline| now >= deadline) {
                return Err(ClientError::Io);
            }
            transport.deadline = self.timeout.map(|timeout| now + timeout);
        }
        let mut builder = ClientConfig::builder(Arc::new(Unchecked));
        if self.host.parse::<IpAddr>().is_err() {
            builder = builder.server_name(self.host);
        }
        let config = builder.build().map_err(|_| ClientError::Io)?;
        let mut stream =
            Stream::connect(Arc::new(config), transport).map_err(|error| {
                match error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<oxi_ssl::tls::Error>())
                {
                    Some(oxi_ssl::tls::Error::NotTls) => ClientError::NotTls,
                    _ => ClientError::Io,
                }
            })?;
        stream.write_all(&message)?;
        stream.flush()?;
        let der = read_response(&mut stream)?;
        let _ = stream.close();
        Ok(der)
    }
}

/// The shortest line, its line end included, that both oracles take as a
/// proxy's status line: `HTTP/1.x NNN` and a `\n`. They skip shorter lines
/// before it, and a proxy that sends none is one that timed out.
const SHORTEST_STATUS: usize = 13;

/// Opens a `CONNECT` tunnel to `host` and `port` through the proxy at the
/// far end of `transport`, with the request `s_client -proxy` sends and no
/// credentials, which neither oracle takes from the proxy's URL, and reads
/// the answer with `s_client`'s reader ([`proxy::answer`]), its status
/// line the first of [`SHORTEST_STATUS`] bytes or more.
///
/// # Errors
///
/// [`ClientError::TunnelRefused`] for a status the oracles refuse;
/// [`ClientError::TunnelSilent`] when no status line comes back, which the
/// oracles wait for until `-timeout` and report as a timeout, and without
/// `-timeout` wait for ever; [`ClientError::Io`] for an answer past
/// [`proxy::BUDGET`], where they read on until `-timeout`.
fn tunnel(transport: &mut Timed<'_>, host: &str, port: u16) -> Result<(), ClientError> {
    let request = proxy::request(host, &port.to_string(), None, None);
    let mut plain = Plain::new(transport, proxy::BUDGET);
    plain.send(&request);
    match proxy::answer(&mut plain, SHORTEST_STATUS) {
        proxy::Answer::Open => Ok(()),
        proxy::Answer::Refused(why) => Err(ClientError::TunnelRefused(why)),
        proxy::Answer::Silent => Err(ClientError::TunnelSilent),
        proxy::Answer::TooMuch => Err(ClientError::Io),
    }
}

/// The certificate check of the TLS under an `https` OCSP request: none,
/// as both oracles make none ([`Post::send_tls`]).
struct Unchecked;

impl CertificateVerifier for Unchecked {
    fn verify(
        &self,
        _: &Certificate,
        _: &[Certificate],
        _: &[Option<Vec<u8>>],
        _: Option<&str>,
        _: UnixTime,
    ) -> Result<(), oxi_ssl::tls::Error> {
        Ok(())
    }
}

/// A request's head, written one field at a time. No field may hold a CR,
/// LF or NUL: one would end its line early, and what follows it would read
/// as headers, or as a request of its own. Both oracles refuse such a
/// request before sending any of it.
struct Head(Vec<u8>);

impl Head {
    /// `METHOD TARGET HTTP/1.0`, the target `path`, or through a proxy the
    /// whole URL, `http://host:port` and `path`, as both oracles write it.
    fn request(
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        proxied: bool,
    ) -> Result<Self, ClientError> {
        let mut head = Self(Vec::new());
        head.put(method.as_bytes())?;
        head.0.push(b' ');
        if proxied {
            head.put(format!("http://{}:{port}", bracketed(host)).as_bytes())?;
        }
        head.put(path.as_bytes())?;
        head.0.extend_from_slice(b" HTTP/1.0\r\n");
        Ok(head)
    }

    /// Appends `field`, or refuses it when it holds a CR, LF or NUL.
    fn put(&mut self, field: &[u8]) -> Result<(), ClientError> {
        if field.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
            return Err(ClientError::Malformed("request"));
        }
        self.0.extend_from_slice(field);
        Ok(())
    }

    /// `name: value`.
    fn header(&mut self, name: &[u8], value: &[u8]) -> Result<(), ClientError> {
        self.put(name)?;
        self.0.extend_from_slice(b": ");
        self.put(value)?;
        self.0.extend_from_slice(b"\r\n");
        Ok(())
    }

    /// The head, ended by its blank line.
    fn end(mut self) -> Vec<u8> {
        self.0.extend_from_slice(b"\r\n");
        self.0
    }
}

/// Connects to the first address of `host` that answers, trying again
/// until `deadline` while none does, as both oracles retry under
/// `-timeout`; with no deadline, once.
fn connect(host: &str, port: u16, deadline: Option<Instant>) -> Result<TcpStream, ClientError> {
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| ClientError::Connect)?
        .collect();
    loop {
        for address in &addresses {
            let attempt = match deadline {
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(ClientError::Connect);
                    }
                    TcpStream::connect_timeout(address, left)
                }
                None => TcpStream::connect(address),
            };
            if let Ok(stream) = attempt {
                return Ok(stream);
            }
        }
        match deadline {
            Some(deadline) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => return Err(ClientError::Connect),
        }
    }
}

/// A stream whose every read and write ends by a deadline.
pub struct Timed<'a> {
    /// The connection.
    pub stream: &'a mut TcpStream,
    /// When reading and writing must be done, if ever.
    pub deadline: Option<Instant>,
}

impl Timed<'_> {
    fn left(&self) -> io::Result<Option<Duration>> {
        match self.deadline {
            None => Ok(None),
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    Err(io::ErrorKind::TimedOut.into())
                } else {
                    Ok(Some(left))
                }
            }
        }
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.stream.set_read_timeout(left)?;
        self.stream.read(buf)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.stream.set_write_timeout(left)?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Reads bytes one buffer at a time, handing out lines and exact runs of
/// bytes, so nothing past what is asked for is kept longer than one
/// buffer.
pub struct Lines<R> {
    inner: R,
    buffer: [u8; 4096],
    start: usize,
    end: usize,
}

/// What reading a line found.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A line, without its `\n` or `\r\n`.
    Text(Vec<u8>),
    /// A line longer than the limit, of which this much was read.
    TooLong(Vec<u8>),
    /// The stream ended before a line end, after these bytes.
    End(Vec<u8>),
}

impl<R: Read> Lines<R> {
    /// Reads from `inner`.
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buffer: [0; 4096],
            start: 0,
            end: 0,
        }
    }

    fn fill(&mut self) -> io::Result<bool> {
        if self.start < self.end {
            return Ok(true);
        }
        self.start = 0;
        self.end = loop {
            match self.inner.read(&mut self.buffer) {
                Ok(read) => break read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        };
        Ok(self.end > 0)
    }

    /// The next line of at most `limit` bytes, its line end included.
    ///
    /// # Errors
    ///
    /// Any read error, a timeout among them.
    pub fn line(&mut self, limit: usize) -> io::Result<Line> {
        let mut line = Vec::new();
        loop {
            if !self.fill()? {
                return Ok(Line::End(line));
            }
            let available = &self.buffer[self.start..self.end];
            let room = limit.saturating_sub(line.len());
            match available.iter().position(|&byte| byte == b'\n') {
                Some(at) if at < room => {
                    line.extend_from_slice(&available[..at]);
                    self.start += at + 1;
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(Line::Text(line));
                }
                _ => {
                    let take = available.len().min(room);
                    line.extend_from_slice(&available[..take]);
                    self.start += take;
                    if line.len() >= limit {
                        return Ok(Line::TooLong(line));
                    }
                }
            }
        }
    }

    /// Exactly `count` bytes, appended to `out`; whether the stream held
    /// that many.
    ///
    /// # Errors
    ///
    /// Any read error, a timeout among them.
    pub fn exact(&mut self, count: usize, out: &mut Vec<u8>) -> io::Result<bool> {
        let mut left = count;
        while left > 0 {
            if !self.fill()? {
                return Ok(false);
            }
            let take = (self.end - self.start).min(left);
            out.extend_from_slice(&self.buffer[self.start..self.start + take]);
            self.start += take;
            left -= take;
        }
        Ok(true)
    }

    /// One element with a definite length, of at most `max` bytes in all,
    /// as both oracles' clients read a response: its header read as far as
    /// the length, then its contents. `Ok(None)` when the element has an
    /// indefinite length, does not fit in `max`, or the stream ends inside
    /// it.
    ///
    /// # Errors
    ///
    /// Any read error, a timeout among them.
    pub fn der(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        Ok(self.element(&mut out, max, 0)?.then_some(out))
    }

    /// One BER element of at most `max` bytes in all, as both oracles'
    /// responders read a request: a definite length read as far as it
    /// says, and an indefinite one by reading the elements it holds up to
    /// its end-of-contents octets, nested at most [`MAX_DEPTH`] deep.
    /// What follows the element is left unread. `Ok(None)` when the
    /// element breaks those rules or the stream ends inside it.
    ///
    /// # Errors
    ///
    /// Any read error, a timeout among them.
    pub fn ber(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        Ok(self.element(&mut out, max, MAX_DEPTH)?.then_some(out))
    }

    /// Appends one element to `out`, which holds at most `max` bytes in
    /// all, with indefinite lengths nested at most `depth` deep; whether
    /// it read one.
    fn element(&mut self, out: &mut Vec<u8>, max: usize, depth: usize) -> io::Result<bool> {
        let start = out.len();
        if start + 2 > max || !self.exact(2, out)? {
            return Ok(false);
        }
        let (tag, first) = (out[start], out[start + 1]);
        if tag & 0x1f == 0x1f {
            return Ok(false);
        }
        let contents = match first {
            0x80 => {
                if tag & 0x20 == 0 || depth == 0 {
                    return Ok(false);
                }
                loop {
                    let at = out.len();
                    if !self.element(out, max, depth - 1)? {
                        return Ok(false);
                    }
                    if out[at..] == [0, 0] {
                        return Ok(true);
                    }
                }
            }
            short if short < 0x80 => usize::from(short),
            long => {
                let count = usize::from(long & 0x7f);
                if count > 4 || out.len() + count > max || !self.exact(count, out)? {
                    return Ok(false);
                }
                out[start + 2..]
                    .iter()
                    .fold(0usize, |value, &byte| (value << 8) | usize::from(byte))
            }
        };
        if contents > max - out.len() {
            return Ok(false);
        }
        self.exact(contents, out)
    }
}

/// Reads an OCSP response off an HTTP response, as both oracles accept
/// one: a status line `HTTP/1.x 200`, headers of at most
/// [`MAX_RESPONSE_LINE`] bytes each, among which every `Content-Type`
/// names `application/ocsp-response` (any case, parameters allowed), at
/// least one does, and every `Content-Length` matches the DER; then one
/// DER element of at most [`MAX_RESPONSE`] bytes. What follows the element
/// is left unread.
///
/// # Errors
///
/// [`ClientError::Malformed`] for a response these rules refuse, and
/// [`ClientError::Io`] for a failed or timed-out read.
pub fn read_response(stream: &mut impl Read) -> Result<Vec<u8>, ClientError> {
    let mut lines = Lines::new(stream);
    let Line::Text(status) = lines.line(MAX_RESPONSE_LINE)? else {
        return Err(ClientError::Malformed("status line"));
    };
    let mut words = status.splitn(3, |&byte| byte == b' ');
    let version = words.next().unwrap_or_default();
    let code = words.next().unwrap_or_default();
    if !(version.starts_with(b"HTTP/1.") && code == b"200") {
        return Err(ClientError::Malformed("status"));
    }
    let mut content_type = false;
    let mut length: Option<usize> = None;
    loop {
        let line = match lines.line(MAX_RESPONSE_LINE)? {
            Line::Text(line) if line.is_empty() => break,
            Line::Text(line) => line,
            Line::TooLong(_) | Line::End(_) => return Err(ClientError::Malformed("header line")),
        };
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        let value = value[1..].trim_ascii();
        if name.eq_ignore_ascii_case(b"content-type") {
            let media = value
                .split(|&byte| byte == b';')
                .next()
                .unwrap_or_default()
                .trim_ascii();
            if !media.eq_ignore_ascii_case(b"application/ocsp-response") {
                return Err(ClientError::Malformed("content type"));
            }
            content_type = true;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let given = std::str::from_utf8(value)
                .ok()
                .and_then(|text| text.parse().ok());
            if given.is_none() || (length.is_some() && length != given) {
                return Err(ClientError::Malformed("content length"));
            }
            length = given;
        }
    }
    if !content_type {
        return Err(ClientError::Malformed("content type"));
    }
    let der = lines
        .der(MAX_RESPONSE)?
        .ok_or(ClientError::Malformed("DER"))?;
    if length.is_some_and(|length| length != der.len()) {
        return Err(ClientError::Malformed("content length"));
    }
    Ok(der)
}

/// The most DER `verify -crl_download` takes in a CRL, as
/// X509_CRL_load_http(3) gives it for both oracles: 32 MiB.
pub const MAX_CRL: usize = 32 << 20;
/// The longest status or header line of an answer to [`fetch`]'s GET,
/// its line end included, as both oracles: they refuse one of 1,024
/// bytes. The OCSP client reads lines of up to [`MAX_RESPONSE_LINE`].
pub const MAX_ANSWER_LINE: usize = 1023;
/// The most header lines an answer to [`fetch`]'s GET may have, as both
/// oracles: they refuse the 255th. The OCSP client counts none.
pub const MAX_ANSWER_HEADERS: usize = 254;
/// How many redirections a CRL download follows, as both oracles: the
/// fiftieth fails it.
pub const MAX_REDIRECTS: usize = 49;
/// How long one CRL download may take, connecting included. Both oracles
/// wait for ever, retrying a refused connection, so an unreachable
/// distribution point stops them; oxi-ssl gives up.
pub const CRL_TIME: Duration = Duration::from_secs(30);

/// Fetches the DER at `url` with HTTP/1.0 GET, as `verify -crl_download`
/// fetches a CRL in both oracles: `GET PATH HTTP/1.0` with a `Host`
/// header of the host alone; a `200` answer whose `Content-Type`, if any,
/// is not `text/...` and whose `Content-Length`, if any, matches the one
/// DER element that follows, of at most `max` bytes; a `301` or `302`
/// followed to the URL its first `Location` that is not empty names, read
/// as `-url` is, or to the path it names on the same host and port when it
/// starts with `/`, at most [`MAX_REDIRECTS`] times. A request whose host
/// `proxy` sends through a proxy goes there, naming the URL in full, as
/// 4.1.1 sends it. Everything ends by `deadline`.
///
/// # Errors
///
/// [`ClientError`] when no connection opens, an exchange fails or runs
/// past `deadline`, or an answer breaks those rules.
pub fn fetch(
    url: &Url,
    max: usize,
    deadline: Instant,
    proxy: &Proxy,
) -> Result<Vec<u8>, ClientError> {
    let mut url = url.clone();
    for _ in 0..=MAX_REDIRECTS {
        if url.tls {
            return Err(ClientError::Malformed("scheme"));
        }
        let route = proxy.for_host(&url.host);
        let head = get_head(&url, route.is_some())?;
        let (host, port) = route.unwrap_or_else(|| (url.host.clone(), url.port));
        let mut stream = connect(&host, port, Some(deadline))?;
        let mut timed = Timed {
            stream: &mut stream,
            deadline: Some(deadline),
        };
        timed.write_all(&head)?;
        match read_answer(&mut timed, max)? {
            Answer::Body(der) => return Ok(der),
            Answer::Moved(location) => url = moved(url, location)?,
        }
    }
    Err(ClientError::Malformed("redirections"))
}

/// Where a redirection from `url` to `location` leads, as both oracles
/// follow it: a path that starts with `/`, taken as it is, on the same
/// host and port, or else a URL read as [`Url::parse`] reads `-url`, so
/// `host:port/path` without a scheme is an `http` one.
fn moved(url: Url, location: Vec<u8>) -> Result<Url, ClientError> {
    if location.starts_with(b"/") {
        let path = String::from_utf8(location).map_err(|_| ClientError::Malformed("location"))?;
        return Ok(Url { path, ..url });
    }
    Url::parse(&location).ok_or(ClientError::Malformed("location"))
}

/// The head of [`fetch`]'s GET for `url`: `GET PATH HTTP/1.0`, or
/// through a proxy `GET http://HOST:PORT/PATH HTTP/1.0`, and a `Host`
/// header of the host alone.
///
/// # Errors
///
/// [`ClientError::Malformed`] when the path or host holds a CR, LF or NUL.
pub fn get_head(url: &Url, proxied: bool) -> Result<Vec<u8>, ClientError> {
    let mut head = Head::request("GET", &url.host, url.port, &url.path, proxied)?;
    head.header(b"Host", url.host_header().as_bytes())?;
    Ok(head.end())
}

/// What a GET answer holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// The DER of a `200`.
    Body(Vec<u8>),
    /// The `Location` of a `301` or `302`.
    Moved(Vec<u8>),
}

/// Reads one answer to a GET under [`fetch`]'s rules: the DER of a `200`,
/// or the first `Location` of a `301` or `302` that is not empty, after a status line and at most
/// [`MAX_ANSWER_HEADERS`] header lines of at most [`MAX_ANSWER_LINE`]
/// bytes each.
///
/// # Errors
///
/// [`ClientError::Malformed`] for an answer those rules refuse, and
/// [`ClientError::Io`] for a failed or timed-out read.
pub fn read_answer(stream: &mut impl Read, max: usize) -> Result<Answer, ClientError> {
    let mut lines = Lines::new(stream);
    let Line::Text(status) = lines.line(MAX_ANSWER_LINE)? else {
        return Err(ClientError::Malformed("status line"));
    };
    // Both oracles read the status line up to a CR or NUL in it.
    let status = status
        .split(|&byte| byte == b'\r' || byte == 0)
        .next()
        .unwrap_or_default();
    let mut words = status.splitn(3, |&byte| byte == b' ');
    let version = words.next().unwrap_or_default();
    let code = words.next().unwrap_or_default();
    if !version.starts_with(b"HTTP/1.") || !matches!(code, b"200" | b"301" | b"302") {
        return Err(ClientError::Malformed("status"));
    }
    let mut length: Option<usize> = None;
    let mut location = None;
    for count in 0.. {
        let line = match lines.line(MAX_ANSWER_LINE)? {
            Line::Text(line) if line.is_empty() => break,
            Line::Text(_) if count == MAX_ANSWER_HEADERS => {
                return Err(ClientError::Malformed("header lines"));
            }
            Line::Text(line) => line,
            Line::TooLong(_) | Line::End(_) => return Err(ClientError::Malformed("header line")),
        };
        let Some((name, value)) = answer_header(&line) else {
            continue;
        };
        if name.eq_ignore_ascii_case(b"content-type")
            && value
                .get(..5)
                .is_some_and(|media| media.eq_ignore_ascii_case(b"text/"))
        {
            return Err(ClientError::Malformed("content type"));
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let given = std::str::from_utf8(value)
                .ok()
                .and_then(|text| text.parse().ok());
            if given.is_none() || (length.is_some() && length != given) {
                return Err(ClientError::Malformed("content length"));
            }
            length = given;
        } else if name.eq_ignore_ascii_case(b"location") && location.is_none() && !value.is_empty()
        {
            location = Some(value.to_vec());
        }
    }
    if code != b"200" {
        return location
            .map(Answer::Moved)
            .ok_or(ClientError::Malformed("location"));
    }
    let der = lines.der(max)?.ok_or(ClientError::Malformed("DER"))?;
    if length.is_some_and(|length| length != der.len()) {
        return Err(ClientError::Malformed("content length"));
    }
    Ok(Answer::Body(der))
}

/// A header line of a GET answer as both oracles read it: its name, up to
/// the first colon, and its value, from the first byte after it that is
/// not white space up to the first CR, its trailing white space dropped;
/// `None` for a line without a colon, or with a NUL, which both skip.
/// No value holds a CR, LF or NUL, so a `Location` carries none into the
/// next request.
fn answer_header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    if line.contains(&0) {
        return None;
    }
    let colon = line.iter().position(|&byte| byte == b':')?;
    let (name, value) = line.split_at(colon);
    let value = value[1..]
        .trim_ascii_start()
        .split(|&byte| byte == b'\r')
        .next()
        .unwrap_or_default()
        .trim_ascii_end();
    Some((name, value))
}

/// What a client sent the server.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// The DER of a request, and the request's first line.
    Request {
        /// The first line, without its line end.
        first_line: Vec<u8>,
        /// The OCSP request's DER, not yet parsed.
        der: Vec<u8>,
    },
    /// A request the server refuses: the first line when there was one,
    /// the server's message lines, and the HTTP status line it answers
    /// with before the malformedRequest response.
    Malformed {
        /// The first line, when one was read.
        first_line: Option<Vec<u8>>,
        /// What the server says about it, each line after `ocsp: `.
        why: Vec<Vec<u8>>,
        /// `HTTP/1.0 400 Bad Request`, or `HTTP/1.0 200 OK` for `GET /`.
        status: &'static str,
    },
    /// The client went away or ran out of time before sending a request:
    /// nothing is answered.
    Nothing,
}

/// Reads one request as both oracles' responders read it: a first line
/// of `POST` or `GET` and at most [`MAX_LINE`] bytes; for `POST`, header
/// lines read and dropped up to the blank line (any number of them, each
/// bounded), then one BER element of at most [`MAX_REQUEST`] bytes,
/// whatever `Content-Length` says; for `GET`, the rest of the path after
/// `/` read as base64, `%`-escapes decoded (RFC 6960 appendix A.1), and
/// the first BER element of what it decodes to. Bytes after the element
/// are left, in both. The deadline covers the whole request: past it, or
/// at an end before the first line, the client gets nothing.
pub fn read_request(stream: &mut TcpStream, deadline: Instant) -> Received {
    let mut timed = Timed {
        stream,
        deadline: Some(deadline),
    };
    let mut lines = Lines::new(&mut timed);
    match read_request_from(&mut lines) {
        Ok(received) => received,
        Err(_) => Received::Nothing,
    }
}

fn malformed(first_line: Option<Vec<u8>>, why: Vec<Vec<u8>>) -> Received {
    Received::Malformed {
        first_line,
        why,
        status: "HTTP/1.0 400 Bad Request",
    }
}

/// [`read_request`] over any reader, for tests and the fuzz target.
///
/// # Errors
///
/// A read error, a timeout among them.
pub fn read_request_from<R: Read>(lines: &mut Lines<R>) -> io::Result<Received> {
    let first = match lines.line(MAX_LINE)? {
        Line::Text(line) => line,
        Line::End(partial) if partial.is_empty() => return Ok(Received::Nothing),
        Line::End(partial) | Line::TooLong(partial) => {
            return Ok(malformed(
                Some(partial),
                vec![b"cannot parse HTTP header: missing end of line".to_vec()],
            ));
        }
    };
    if let Some(rest) = first.strip_prefix(b"GET ") {
        return Ok(get(first.clone(), rest));
    }
    if !first.starts_with(b"POST ") {
        let mut why = b"HTTP request does not begin with GET or POST: ".to_vec();
        why.extend_from_slice(&first);
        return Ok(malformed(Some(first), vec![why]));
    }
    loop {
        let why: &[u8] = match lines.line(MAX_LINE)? {
            Line::Text(line) if line.is_empty() => break,
            Line::Text(_) => continue,
            Line::End(partial) if partial.is_empty() => b"error reading HTTP header",
            Line::End(_) | Line::TooLong(_) => b"error parsing HTTP header: missing end of line",
        };
        return Ok(malformed(Some(first), vec![why.to_vec()]));
    }
    Ok(match lines.ber(MAX_REQUEST)? {
        Some(der) => Received::Request {
            first_line: first,
            der,
        },
        None => malformed(
            Some(first),
            vec![b"error parsing DER-encoded request content".to_vec()],
        ),
    })
}

/// A `GET` request: its path after `/`, `%`-decoded, then base64-decoded.
fn get(first_line: Vec<u8>, rest: &[u8]) -> Received {
    let Some(at) = find(rest, b" HTTP/") else {
        return malformed(
            Some(first_line),
            vec![
                b"invalid GET -- bad HTTP/version string: ".to_vec(),
                Vec::new(),
            ],
        );
    };
    let target = &rest[..at];
    let Some(encoded) = target.strip_prefix(b"/") else {
        return malformed(
            Some(first_line),
            vec![b"error parsing DER-encoded request content".to_vec()],
        );
    };
    if encoded.is_empty() {
        return Received::Malformed {
            first_line: Some(first_line),
            why: Vec::new(),
            status: "HTTP/1.0 200 OK",
        };
    }
    let Some(base64) = percent_decode(encoded) else {
        let mut why = b"invalid GET request -- bad URL encoding: ".to_vec();
        why.extend_from_slice(encoded);
        return malformed(Some(first_line), vec![why]);
    };
    let element = decode_base64(&base64)
        .and_then(|bytes| Lines::new(bytes.as_slice()).ber(MAX_REQUEST).ok().flatten());
    match element {
        Some(der) => Received::Request { first_line, der },
        None => malformed(
            Some(first_line),
            vec![b"error parsing DER-encoded request content".to_vec()],
        ),
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// `%XX` escapes decoded; `None` for a `%` without two hex digits.
fn percent_decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while let Some(&byte) = text.get(at) {
        if byte == b'%' {
            let digits = text.get(at + 1..at + 3)?;
            let text = std::str::from_utf8(digits).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    Some(out)
}

/// Standard base64 with padding, or `None`.
fn decode_base64(text: &[u8]) -> Option<Vec<u8>> {
    oxi_ssl::pem::base64::decode(text).ok()
}

/// The answer to a request: the HTTP head both oracles write, then the
/// DER, after `prefix` (the error status line a malformed request gets).
pub fn response_message(prefix: Option<&str>, der: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(status) = prefix {
        out.extend_from_slice(status.as_bytes());
        out.extend_from_slice(b"\r\n\r\n\r\n");
    }
    out.extend_from_slice(
        format!(
            "HTTP/1.0 200 OK\r\nContent-type: application/ocsp-response\r\nContent-Length: {}\r\n\r\n",
            der.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(der);
    out
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{
        ClientError, Line, Lines, MAX_LINE, MAX_RESPONSE_LINE, Proxy, Received, Url,
        read_request_from, read_response,
    };

    #[test]
    fn a_proxy_shows_no_credentials() {
        let shown = format!(
            "{:?}",
            Proxy::new(Some(b"http://alice:s3cret@proxy:3128/x"), Some(b"h"))
        );
        assert_eq!(
            shown,
            r#"Proxy { proxy: Some("http://****@proxy:3128/x"), no_proxy: Some("h") }"#
        );
    }

    /// With both lists given, the environment is not read.
    #[test]
    fn the_proxy_is_its_host_and_port_unless_the_host_is_listed() {
        let at = |host: &str, port| Some((host.to_string(), port));
        let pick =
            |proxy: &[u8], hosts: &[u8], host| Proxy::new(Some(proxy), Some(hosts)).for_host(host);
        assert_eq!(pick(b"proxy:3128", b"", "ocsp.example"), at("proxy", 3128));
        assert_eq!(
            pick(
                b"http://user:pass@proxy/path?query#part",
                b"",
                "ocsp.example"
            ),
            at("proxy", 80)
        );
        assert_eq!(
            pick(b"https://proxy", b"", "ocsp.example"),
            at("proxy", 443)
        );
        assert_eq!(pick(b"[::1]:8080", b"", "ocsp.example"), at("::1", 8080));
        assert_eq!(pick(b"proxy:", b"", "ocsp.example"), None);
        assert_eq!(
            pick(b"proxy", b"a.example, ocsp.example", "ocsp.example"),
            None
        );
        assert_eq!(
            pick(b"proxy", b"a.example, OCSP.example", "ocsp.example"),
            at("proxy", 80),
            "a listed host matches case and all, as both oracles match it"
        );
        assert_eq!(
            pick(b"proxy", b"a.example\tocsp.example", "ocsp.example"),
            None
        );
        assert_eq!(
            pick(b"proxy", b"example,ocsp", "ocsp.example"),
            at("proxy", 80),
            "a listed host matches whole"
        );
    }

    fn url(text: &str) -> Option<(bool, String, u16, String)> {
        Url::parse(text.as_bytes()).map(|url| (url.tls, url.host, url.port, url.path))
    }

    #[test]
    fn urls_read_as_the_oracles_read_them() {
        let it = |tls, host: &str, port, path: &str| {
            Some((tls, host.to_string(), port, path.to_string()))
        };
        assert_eq!(url("http://a:81/p?q#f"), it(false, "a", 81, "/p?q"));
        assert_eq!(url("https://u:p@a"), it(true, "a", 443, "/"));
        assert_eq!(url("a:8/x"), it(false, "a", 8, "/x"));
        assert_eq!(url("http://a?q"), it(false, "a", 80, "/?q"));
        assert_eq!(url("http://[::1]:9/v"), it(false, "::1", 9, "/v"));
        assert_eq!(url("http://:80/x"), it(false, "", 80, "/x"));
        assert_eq!(url("http://a:0/"), it(false, "a", 0, "/"));
        for refused in [
            "HTTP://a/",
            "ftp://a/",
            "http://a:/x",
            "http://a:70000/",
            "http://a:8a/",
            "http://[::1",
        ] {
            assert_eq!(url(refused), None, "{refused}");
        }
        let v6 = Url::parse(b"http://[::1]:9/").expect("parses");
        assert_eq!(v6.host_header(), "[::1]");
    }

    /// A URL keeps a CR, LF or NUL, as both oracles read it, and no
    /// request carries one: they refuse the request instead.
    #[test]
    fn no_request_carries_a_cr_lf_or_nul() {
        let url = Url::parse(b"http://a:8/p").expect("parses");
        assert_eq!(
            super::get_head(&url, false).as_deref(),
            Ok(&b"GET /p HTTP/1.0\r\nHost: a\r\n\r\n"[..])
        );
        for text in [
            &b"http://a/p\r\nX: y\r\n\r\nGET /q"[..],
            b"http://a/p\nX: y",
            b"http://a/p\rX: y",
            b"http://a/p\0q",
            b"http://a\r\nX/p",
        ] {
            let url = Url::parse(text).expect("parses");
            assert_eq!(
                super::get_head(&url, true),
                Err(ClientError::Malformed("request")),
                "{text:?}"
            );
            let post = super::Post {
                host: &url.host,
                port: url.port,
                path: &url.path,
                host_header: &url.host_header(),
                headers: &[],
                proxy: None,
                timeout: None,
            };
            assert_eq!(
                post.message(b""),
                Err(ClientError::Malformed("request")),
                "{text:?}"
            );
        }
        let post = |headers: &[(Vec<u8>, Vec<u8>)]| {
            super::Post {
                host: "a",
                port: 80,
                path: "/",
                host_header: "a",
                headers,
                proxy: None,
                timeout: None,
            }
            .message(b"")
        };
        assert!(post(&[]).is_ok());
        for (name, value) in [("A", "b\r\nX: y"), ("A\rX", "b"), ("A", "b\0")] {
            let headers = [(name.as_bytes().to_vec(), value.as_bytes().to_vec())];
            assert_eq!(post(&headers), Err(ClientError::Malformed("request")));
        }
    }

    /// Both oracles end the status line and a header's value at a bare
    /// CR, start the value past any white space, a CR included, and skip a
    /// header that holds a NUL, so a `Location` carries none of these
    /// into the next request.
    #[test]
    fn a_header_ends_at_a_bare_cr() {
        let moved = |headers: &[u8]| {
            let answer = [b"HTTP/1.0 302\rjunk\r\n", headers, b"\r\n"].concat();
            super::read_answer(&mut answer.as_slice(), 100)
        };
        let to = |location: &[u8]| Ok(super::Answer::Moved(location.to_vec()));
        assert_eq!(moved(b"Location: http://a/b\rX: y\r\n"), to(b"http://a/b"));
        assert_eq!(moved(b"Location: \r http://a/b\r \r\n"), to(b"http://a/b"));
        assert_eq!(moved(b"Location: \rjunk\r\n"), to(b"junk"));
        assert_eq!(moved(b"X\rLocation: http://a/b\r\n").ok(), None);
        assert_eq!(moved(b"Location: http://a/b\0\r\n").ok(), None);
        assert_eq!(
            moved(b"Location: http://a/b\0\r\nLocation: http://a/c\r\n"),
            to(b"http://a/c")
        );
        // The first that is not empty, as both oracles follow it.
        assert_eq!(
            moved(b"Location: http://a/b\r\nLocation: http://a/c\r\n"),
            to(b"http://a/b")
        );
        assert_eq!(
            moved(b"Location: \t\r\nLocation: http://a/c\r\n"),
            to(b"http://a/c")
        );
        let body = |headers: &[u8]| {
            let answer = [b"HTTP/1.0 200 O\0K\r\n", headers, b"\r\n", ELEMENT].concat();
            super::read_answer(&mut answer.as_slice(), 100)
        };
        let der = Ok(super::Answer::Body(ELEMENT.to_vec()));
        assert_eq!(body(b"Content-Length: 5\r6\r\n"), der);
        assert_eq!(body(b"Content-Length: 6\0junk\r\n"), der);
        assert!(body(b"Content-Length: 5junk\r\n").is_err());
    }

    /// Both oracles take an answer's status and header lines of 1,023
    /// bytes, their line ends included, and 254 header lines; they refuse
    /// a line of 1,024 and the 255th header line.
    #[test]
    fn answer_lines_stop_at_the_oracles_limits() {
        let answer = |status: usize, header: usize, count: usize| {
            let status = [
                b"HTTP/1.0 200 ".as_slice(),
                &vec![b'O'; status - 15],
                b"\r\n",
            ]
            .concat();
            let header = [b"X: ".as_slice(), &vec![b'a'; header - 5], b"\r\n"].concat();
            let bytes = [
                status,
                header.repeat(count),
                b"\r\n".to_vec(),
                ELEMENT.to_vec(),
            ]
            .concat();
            super::read_answer(&mut bytes.as_slice(), 100).is_ok()
        };
        assert!(answer(1023, 1023, 1));
        assert!(!answer(1024, 1023, 1));
        assert!(!answer(1023, 1024, 1));
        assert!(answer(20, 20, 254));
        assert!(!answer(20, 20, 255));
    }

    /// Both oracles follow a path that starts with `/` on the same host
    /// and port, `//` included, and take it as it is; anything else they
    /// read as `-url`, a scheme-less `host:port/path` as `http`.
    #[test]
    fn a_redirection_to_a_path_stays_on_the_host() {
        let from = Url::parse(b"http://a:8/x").expect("parses");
        let to = |location: &[u8]| {
            super::moved(from.clone(), location.to_vec())
                .ok()
                .map(|url| (url.tls, url.host, url.port, url.path))
        };
        let it = |tls, host: &str, port, path: &str| {
            Some((tls, host.to_string(), port, path.to_string()))
        };
        assert_eq!(to(b"/r?q#f"), it(false, "a", 8, "/r?q#f"));
        assert_eq!(to(b"//b:9/r"), it(false, "a", 8, "//b:9/r"));
        assert_eq!(to(b"http://b:9/r"), it(false, "b", 9, "/r"));
        assert_eq!(to(b"https://b/r"), it(true, "b", 443, "/r"));
        assert_eq!(to(b"b:9/r"), it(false, "b", 9, "/r"));
        assert_eq!(to(b"r"), it(false, "r", 80, "/"));
        for refused in [&b"HTTP://b/r"[..], b"ftp://b/r", b"b:x/r"] {
            assert_eq!(to(refused), None, "{refused:?}");
        }
    }

    /// Both oracles take `http_proxy` before `HTTP_PROXY` and go direct
    /// to a host `no_proxy` names exactly, case and all.
    #[test]
    fn a_proxy_serves_every_host_the_direct_list_leaves_out() {
        let proxy = |proxy: &str, no_proxy: Option<&str>, host: &str| {
            super::Proxy::new(Some(proxy.as_bytes()), no_proxy.map(str::as_bytes)).for_host(host)
        };
        let at = |host: &str, port| Some((host.to_string(), port));
        assert_eq!(proxy("http://u:p@p:8/x", None, "a"), at("p", 8));
        assert_eq!(proxy("p", None, "a"), at("p", 80));
        assert_eq!(proxy("https://p", None, "a"), at("p", 443));
        assert_eq!(proxy("p", Some("b, a"), "a"), None);
        assert_eq!(proxy("p", Some("b\ta"), "a"), None);
        assert_eq!(proxy("p", Some("::1"), "::1"), None);
        for missed in ["A", ".a", "a:80", "*", "b"] {
            assert_eq!(proxy("p", Some(missed), "a"), at("p", 80), "{missed}");
        }
        let url = Url::parse(b"http://a/p").expect("parses");
        assert_eq!(
            super::get_head(&url, true).as_deref(),
            Ok(&b"GET http://a:80/p HTTP/1.0\r\nHost: a\r\n\r\n"[..])
        );
    }

    fn received(bytes: &[u8]) -> Received {
        read_request_from(&mut Lines::new(bytes)).expect("reads")
    }

    #[test]
    fn a_post_ignores_its_length_and_reads_one_element() {
        let request =
            b"POST /x HTTP/1.1\nContent-Length: 99\r\nX: y\r\n\r\n\x30\x03\x02\x01\x05rest";
        assert_eq!(
            received(request),
            Received::Request {
                first_line: b"POST /x HTTP/1.1".to_vec(),
                der: b"\x30\x03\x02\x01\x05".to_vec(),
            }
        );
    }

    #[test]
    fn lines_stop_at_the_oracles_length() {
        let fits = [b"a".repeat(MAX_LINE - 2), b"\r\n".to_vec()].concat();
        let mut lines = Lines::new(fits.as_slice());
        assert!(matches!(lines.line(MAX_LINE), Ok(Line::Text(_))));
        let over = [b"a".repeat(MAX_LINE - 1), b"\r\n".to_vec()].concat();
        let mut lines = Lines::new(over.as_slice());
        assert!(matches!(lines.line(MAX_LINE), Ok(Line::TooLong(_))));
        let long_post = [b"POST /".to_vec(), over].concat();
        assert!(matches!(received(&long_post), Received::Malformed { .. }));
    }

    /// Both oracles take a line of 2,047 bytes, its line end included, and
    /// refuse one of 2,048, first line or header.
    #[test]
    fn lines_of_2047_bytes_fit() {
        let request = |first: usize, header: usize| {
            let mut bytes = b"POST /".to_vec();
            bytes.extend(std::iter::repeat_n(b'a', first));
            bytes.extend_from_slice(b" HTTP/1.0\r\nX: ");
            bytes.extend(std::iter::repeat_n(b'b', header));
            bytes.extend_from_slice(b"\r\n\r\n\x30\x03\x02\x01\x05");
            matches!(received(&bytes), Received::Request { .. })
        };
        assert!(request(2030, 2042));
        assert!(!request(2031, 2042));
        assert!(!request(2030, 2043));
    }

    #[test]
    fn refusals_say_why() {
        let why = |bytes: &[u8]| match received(bytes) {
            Received::Malformed { why, status, .. } => (why, status),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            why(b"hello\r\n\r\n"),
            (
                vec![b"HTTP request does not begin with GET or POST: hello".to_vec()],
                "HTTP/1.0 400 Bad Request"
            )
        );
        assert_eq!(why(b"GET / HTTP/1.0\r\n\r\n"), (vec![], "HTTP/1.0 200 OK"));
        for (line, refused) in [
            ("PUT / HTTP/1.0", &b"PUT / HTTP/1.0\r\n\r\n"[..]),
            ("post / HTTP/1.0", b"post / HTTP/1.0\r\n\r\n"),
            ("POST", b"POST\r\n\r\n"),
        ] {
            let said = format!("HTTP request does not begin with GET or POST: {line}");
            assert_eq!(
                why(refused),
                (vec![said.into_bytes()], "HTTP/1.0 400 Bad Request")
            );
        }
        assert_eq!(
            why(b"GET /%%%% HTTP/1.0\r\n\r\n").0,
            vec![b"invalid GET request -- bad URL encoding: %%%%".to_vec()]
        );
        assert_eq!(
            why(b"POST / HTTP/1.0\r\n\r\n\x30\x80\x02\x01\x05").0,
            vec![b"error parsing DER-encoded request content".to_vec()]
        );
        assert_eq!(received(b""), Received::Nothing);
        // A header line the stream ends before is an error reading it; one
        // it ends inside has no line end.
        for (ended, said) in [
            (
                &b"POST / HTTP/1.0\r\n"[..],
                &b"error reading HTTP header"[..],
            ),
            (b"POST / HTTP/1.0\r\nX: y\r\n", b"error reading HTTP header"),
            (
                b"POST / HTTP/1.0\r\nX: y\r",
                b"error parsing HTTP header: missing end of line",
            ),
        ] {
            assert_eq!(why(ended).0, vec![said.to_vec()]);
        }
    }

    /// The reference request of these tests: `SEQUENCE { INTEGER 5 }`.
    const ELEMENT: &[u8] = b"\x30\x03\x02\x01\x05";

    fn posted(body: &[u8]) -> Option<Vec<u8>> {
        match received(&[b"POST / HTTP/1.0\r\n\r\n".as_slice(), body].concat()) {
            Received::Request { der, .. } => Some(der),
            _ => None,
        }
    }

    /// Both oracles answer a request whose lengths are indefinite, nested
    /// or not, and leave what follows it.
    #[test]
    fn a_post_reads_one_ber_element_and_leaves_the_rest() {
        let indefinite = b"\x30\x80\x02\x01\x05\x00\x00";
        assert_eq!(
            posted(&[indefinite.as_slice(), b"JUNK"].concat()).as_deref(),
            Some(&indefinite[..])
        );
        let nested = b"\x30\x80\x30\x80\x02\x01\x05\x00\x00\x00\x00";
        assert_eq!(posted(nested).as_deref(), Some(&nested[..]));
        let long_form = b"\x30\x82\x00\x03\x02\x01\x05";
        assert_eq!(posted(long_form).as_deref(), Some(&long_form[..]));
        // Unterminated, primitive, or nested past the depth the library
        // reads.
        assert_eq!(posted(b"\x30\x80\x02\x01\x05"), None);
        assert_eq!(posted(b"\x04\x80\x00\x00"), None);
        let deep = [[0x30, 0x80].repeat(33), vec![0; 66]].concat();
        assert_eq!(posted(&deep), None);
        let deepest = [[0x30, 0x80].repeat(32), vec![0; 64]].concat();
        assert_eq!(posted(&deepest).as_deref(), Some(&deepest[..]));
    }

    #[test]
    fn a_get_takes_the_first_element_of_what_it_decodes() {
        let encoded = |bytes: &[u8]| oxi_ssl::pem::base64::encode(bytes).replace('=', "%3D");
        for (sent, read) in [
            ([ELEMENT, b"\x00\x00"].concat(), ELEMENT),
            ([ELEMENT, b"xyz"].concat(), ELEMENT),
            (
                b"\x30\x80\x02\x01\x05\x00\x00".to_vec(),
                b"\x30\x80\x02\x01\x05\x00\x00",
            ),
        ] {
            let request = format!("GET /{} HTTP/1.0\r\n\r\n", encoded(&sent));
            assert!(
                matches!(received(request.as_bytes()), Received::Request { der, .. } if der == read),
                "{request}"
            );
        }
        let truncated = format!("GET /{} HTTP/1.0\r\n\r\n", encoded(&ELEMENT[..4]));
        assert!(matches!(
            received(truncated.as_bytes()),
            Received::Malformed { .. }
        ));
    }

    #[test]
    fn a_get_carries_base64_with_escapes() {
        assert_eq!(
            received(b"GET /MAMCAQU%3d HTTP/1.0\r\n\r\n"),
            Received::Request {
                first_line: b"GET /MAMCAQU%3d HTTP/1.0".to_vec(),
                der: b"\x30\x03\x02\x01\x05".to_vec(),
            }
        );
    }

    #[test]
    fn a_host_header_given_replaces_the_default() {
        let post = |headers: &[(Vec<u8>, Vec<u8>)]| {
            super::Post {
                host: "::1",
                port: 8,
                path: "/p",
                host_header: "[::1]",
                headers,
                proxy: Some(("proxy".to_string(), 3128)),
                timeout: None,
            }
            .message(b"")
            .expect("writes")
        };
        assert_eq!(
            post(&[]),
            b"POST http://[::1]:8/p HTTP/1.0\r\nHost: [::1]\r\nContent-Type: application/ocsp-request\r\nContent-Length: 0\r\n\r\n"
        );
        let given = post(&[(b"HOST".to_vec(), b"x".to_vec())]);
        assert!(given.starts_with(b"POST http://[::1]:8/p HTTP/1.0\r\nHOST: x\r\nContent-Type"));
    }

    #[test]
    fn der_past_its_cap_is_refused_before_it_is_read() {
        let der = b"\x30\x0a\x04\x08abcdefgh";
        assert_eq!(
            Lines::new(der.as_slice()).der(12).ok(),
            Some(Some(der.to_vec()))
        );
        assert_eq!(Lines::new(der.as_slice()).der(11).ok(), Some(None));
        assert_eq!(
            Lines::new(b"\x30\x85\x01\x00\x00\x00\x00".as_slice())
                .der(usize::MAX)
                .ok(),
            Some(None)
        );
    }

    /// [`read_response`] on `bytes`, on a thread of its own, so that a
    /// reader that never ends fails the test rather than hanging it.
    fn response(bytes: Vec<u8>) -> Result<Vec<u8>, ClientError> {
        let (sender, outcome) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(read_response(&mut bytes.as_slice()));
        });
        outcome
            .recv_timeout(Duration::from_secs(60))
            .expect("read_response returns")
    }

    const HEAD: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n";

    /// Both oracles take a response line of 8,190 bytes, its line end
    /// included, and refuse one of 8,191, status line or header.
    #[test]
    fn response_lines_of_8190_bytes_fit() {
        let header = |length: usize| {
            let line = [b"X: ".as_slice(), &vec![b'a'; length - 5], b"\r\n"].concat();
            assert_eq!(line.len(), length);
            response([HEAD, &line, b"\r\n", ELEMENT].concat())
        };
        assert_eq!(header(MAX_RESPONSE_LINE), Ok(ELEMENT.to_vec()));
        assert!(header(MAX_RESPONSE_LINE + 1).is_err());
        let status = |length: usize| {
            let line = [
                b"HTTP/1.0 200 ".as_slice(),
                &vec![b'O'; length - 15],
                b"\r\n",
            ]
            .concat();
            assert_eq!(line.len(), length);
            response([&line, &HEAD[17..], b"\r\n", ELEMENT].concat())
        };
        assert_eq!(status(MAX_RESPONSE_LINE), Ok(ELEMENT.to_vec()));
        assert!(status(MAX_RESPONSE_LINE + 1).is_err());
    }

    /// Headers the stream ends in or after are refused, as both oracles
    /// refuse them, and the reader stops there.
    #[test]
    fn a_response_that_ends_in_its_headers_is_refused() {
        assert_eq!(
            response(b"HTTP/1.0 200 OK".to_vec()),
            Err(ClientError::Malformed("status line"))
        );
        for ended in [
            HEAD.to_vec(),
            [HEAD, b"X: y"].concat(),
            [HEAD, b"X: y\r\n"].concat(),
        ] {
            assert_eq!(
                response(ended.clone()),
                Err(ClientError::Malformed("header line")),
                "{ended:?}"
            );
        }
    }

    /// Both oracles check each `Content-Type` and `Content-Length` they
    /// meet: one of each that disagrees refuses the response, whichever
    /// comes first.
    #[test]
    fn every_content_type_and_length_must_agree() {
        let with = |headers: &[&str]| {
            let mut head = b"HTTP/1.0 200 OK\r\n".to_vec();
            for header in headers {
                head.extend_from_slice(header.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
            response([&head, b"\r\n".as_slice(), ELEMENT].concat())
        };
        let (right, wrong) = (
            "Content-Type: application/ocsp-response",
            "Content-Type: text/plain",
        );
        assert!(with(&[right, right]).is_ok());
        assert!(with(&[right, wrong]).is_err());
        assert!(with(&[wrong, right]).is_err());
        let (five, six) = ("Content-Length: 5", "Content-Length: 6");
        assert!(with(&[right, five, five]).is_ok());
        assert!(with(&[right, five, six]).is_err());
        assert!(with(&[right, six, five]).is_err());
    }

    #[test]
    fn a_response_needs_its_type_and_a_matching_length() {
        let der = b"\x30\x03\x0a\x01\x01";
        let ok = [
            b"HTTP/1.1 200\r\ncontent-type: Application/OCSP-Response; x=y\r\nContent-Length: 5\r\n\r\n".as_slice(),
            der,
            b"trailing",
        ]
        .concat();
        assert_eq!(read_response(&mut ok.as_slice()), Ok(der.to_vec()));
        for refused in [
            [b"HTTP/1.0 404 Not Found\r\nContent-Type: application/ocsp-response\r\n\r\n".as_slice(), der].concat(),
            [b"HTTP/1.0 200 OK\r\n\r\n".as_slice(), der].concat(),
            [b"HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: 6\r\n\r\n".as_slice(), der].concat(),
            [b"HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n\r\n".as_slice(), &der[..4]].concat(),
            b"HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n\r\n\x30\x84\x10\x00\x00\x00".to_vec(),
        ] {
            assert!(read_response(&mut refused.as_slice()).is_err());
        }
    }
}
