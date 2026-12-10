//! `s_client -proxy`: an HTTP tunnel to the server (RFC 9110 §9.3.6,
//! RFC 2817 §5.2) through the proxy `-proxy` names, as the oracle asks for
//! it, with Basic credentials (RFC 7617) for `-proxy_user` and
//! `-proxy_pass`. The OCSP client opens the same tunnel to an `https`
//! responder (`crate::http`), without credentials, and reads the answer
//! with [`answer`].
//!
//! The proxy's answer comes before TLS from a peer that has not
//! authenticated itself, so it is read through [`Plain`] and held to
//! [`BUDGET`] bytes. Both callers read it as both oracles do: the status
//! line is the first line of [`SHORTEST_STATUS`] bytes or more, checked by
//! its bytes: `HTTP/`, then `1.` for the version, then a status that starts
//! with `2` at the tenth byte; then header lines up to a blank one, or to
//! the end of the stream, and on to TLS. A proxy that sends no status line
//! is one that timed out.

use std::io::{Read, Write};

use zeroize::Zeroizing;

use super::plain::{Plain, TooMuch, c_str};

/// The most bytes a proxy may answer with, as many as the OCSP client
/// takes of a response (`crate::http::MAX_RESPONSE`). The oracle reads as
/// long as the proxy sends.
pub const BUDGET: usize = crate::http::MAX_RESPONSE;

/// The shortest line, its line end included, that both oracles take as a
/// proxy's status line: `HTTP/1.x NNN` and a `\n`. They skip shorter lines
/// before it.
pub const SHORTEST_STATUS: usize = 13;

/// The `CONNECT` request for `host` and `port`, an IPv6 address in
/// brackets, with Basic credentials for `user` and `password` (empty
/// without `-proxy_pass`) when a user is given. It holds their Base64, so
/// it is wiped when dropped.
pub fn request(
    host: &str,
    port: &str,
    user: Option<&[u8]>,
    password: Option<&[u8]>,
) -> Zeroizing<Vec<u8>> {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let head = format!("CONNECT {host}:{port} HTTP/1.0\r\nProxy-Connection: Keep-Alive\r\n");
    let encoded = user.map(|user| {
        let credentials = Zeroizing::new([user, b":", password.unwrap_or_default()].concat());
        Zeroizing::new(oxi_ssl::pem::base64::encode(&credentials))
    });
    // Sized up front: a buffer that grew would leave an unwiped copy.
    let authorization = encoded
        .as_ref()
        .map_or(0, |encoded| AUTHORIZATION.len() + encoded.len() + 2);
    let mut request = Zeroizing::new(Vec::with_capacity(head.len() + authorization + 2));
    request.extend_from_slice(head.as_bytes());
    if let Some(encoded) = encoded {
        request.extend_from_slice(AUTHORIZATION);
        request.extend_from_slice(encoded.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    request
}

const AUTHORIZATION: &[u8] = b"Proxy-Authorization: Basic ";

/// What the tunnel's setup read and wrote, which the oracle counts among
/// the handshake's bytes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tunnel {
    /// The line the oracle prints after `s_client: ` when the tunnel did
    /// not open; `None` when it is open.
    pub refused: Option<Vec<u8>>,
    /// The bytes read.
    pub read: usize,
    /// The bytes written.
    pub written: usize,
}

/// Sends `request` over `stream` and reads the proxy's answer, as
/// `s_client` reads it. A proxy that ends the stream with no status line
/// timed out: both oracles, which `s_client` gives no timeout, wait for
/// ever there, and this says so at once.
pub fn open<S: Read + Write>(stream: &mut S, request: &[u8]) -> Tunnel {
    let mut plain = Plain::new(stream, BUDGET);
    plain.send(request);
    let refused = match answer(&mut plain) {
        Answer::Open => None,
        Answer::Refused(line) => Some([b"HTTP CONNECT failed, ".as_slice(), &line].concat()),
        Answer::Silent => Some(b"HTTP CONNECT timed out".to_vec()),
        Answer::TooMuch => Some(b"HTTP CONNECT failed, answer longer than 102400 bytes".to_vec()),
    };
    Tunnel {
        refused,
        read: plain.read,
        written: plain.written,
    }
}

/// How a proxy answered `CONNECT`.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// A status the oracle takes, then header lines up to a blank one;
    /// the end of the stream ends them too, and the handshake then finds
    /// it.
    Open,
    /// What the oracle says after `HTTP CONNECT failed, ` ([`check_status`]).
    Refused(Vec<u8>),
    /// No status line before the stream ended or failed.
    Silent,
    /// More than [`BUDGET`] bytes.
    TooMuch,
}

/// Reads the proxy's answer to a `CONNECT` sent over `plain`, its status
/// line the first line of at least [`SHORTEST_STATUS`] bytes, its line end
/// included.
pub fn answer<S: Read + Write>(plain: &mut Plain<'_, S>) -> Answer {
    let status = loop {
        let Ok(line) = plain.line() else {
            return Answer::TooMuch;
        };
        if line.is_empty() {
            return Answer::Silent;
        }
        if line.len() >= SHORTEST_STATUS {
            break line;
        }
    };
    if let Err(said) = check_status(&status) {
        return Answer::Refused(said);
    }
    loop {
        match plain.line() {
            Err(TooMuch) => return Answer::TooMuch,
            Ok(line) if line.is_empty() || line == b"\n" || line == b"\r\n" => return Answer::Open,
            Ok(_) => {}
        }
    }
}

/// Checks a status line as the oracle does.
///
/// # Errors
///
/// What the oracle says after `HTTP CONNECT failed, `.
pub fn check_status(line: &[u8]) -> Result<(), Vec<u8>> {
    if !line.starts_with(b"HTTP/") {
        return Err(b"non-HTTP response".to_vec());
    }
    if line.get(5..7) != Some(b"1.") {
        let version = c_str(line.get(5..line.len().min(8)).unwrap_or_default());
        return Err([b"bad HTTP version ".as_slice(), version].concat());
    }
    if line.get(9) != Some(&b'2') {
        let reason = c_str(line.get(9..).unwrap_or_default());
        let end = reason
            .iter()
            .rposition(|&byte| byte != b'\n' && byte != b'\r')
            .map_or(0, |at| at + 1);
        return Err([b"reason=".as_slice(), reason.get(..end).unwrap_or_default()].concat());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Answer, BUDGET, Plain, answer, check_status, open, request};

    /// A proxy that gives `reads` one per read and keeps what is written.
    struct Proxy {
        reads: std::collections::VecDeque<Vec<u8>>,
        written: Vec<u8>,
    }

    impl std::io::Read for Proxy {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let Some(read) = self.reads.pop_front() else {
                return Ok(0);
            };
            let len = read.len().min(buffer.len());
            buffer[..len].copy_from_slice(&read[..len]);
            Ok(len)
        }
    }

    impl std::io::Write for Proxy {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_request_is_the_oracle_s() {
        assert_eq!(
            *request("example.com", "443", None, None),
            b"CONNECT example.com:443 HTTP/1.0\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        assert_eq!(
            *request("::1", "443", Some(b"alice"), Some(b"s3cret")),
            b"CONNECT [::1]:443 HTTP/1.0\r\nProxy-Connection: Keep-Alive\r\nProxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n\r\n"
        );
        assert!(
            request("h", "1", Some(b"alice"), None)
                .windows(14)
                .any(|w| w == b"Basic YWxpY2U6"),
            "an empty password without -proxy_pass"
        );
    }

    #[test]
    fn status_lines_as_the_oracle_reads_them() {
        for line in [
            &b"HTTP/1.0 200 Connection established\r\n"[..],
            b"HTTP/1.1 201 Created\r\n",
            b"HTTP/1.2 2000 x\n",
            b"HTTP/1.0 20x\r\n",
        ] {
            assert_eq!(check_status(line), Ok(()), "{line:?}");
        }
        for (line, said) in [
            (&b"http/1.0 200 OK\r\n"[..], &b"non-HTTP response"[..]),
            (b"", b"non-HTTP response"),
            (b"HTTP/2 200 OK\r\n", b"bad HTTP version 2 2"),
            (b"HTTP/3.4 200 OK\r\n", b"bad HTTP version 3.4"),
            (
                b"HTTP/1.0 407 Proxy Authentication Required\r\n",
                b"reason=407 Proxy Authentication Required",
            ),
            (b"HTTP/1.0 407\r\n", b"reason=407"),
            (b"HTTP/1.0  200 OK\r\n", b"reason= 200 OK"),
            (b"HTTP/1.0 100 Continue\r\n", b"reason=100 Continue"),
            // What follows a NUL is not printed, as both oracles print it.
            (b"HTTP/1.0 407 a\0b\r\n", b"reason=407 a"),
            (b"HTTP/1.0 4\x0007 x\r\n", b"reason=4"),
            (b"HTTP/1\0 200 OK\r\n", b"bad HTTP version 1"),
            (b"HTTP/\x001.0 200\r\n", b"bad HTTP version "),
        ] {
            assert_eq!(check_status(line), Err(said.to_vec()), "{line:?}");
        }
    }

    /// The status line is the first line of 13 bytes or more, its line end
    /// included, for `s_client` and the OCSP client alike; no status line
    /// is a timeout, which `s_client` says at once.
    #[test]
    fn the_status_line_is_the_first_of_13_bytes() {
        let answer_to = |bytes: &[u8]| {
            let mut proxy = Proxy {
                reads: [bytes.to_vec()].into(),
                written: Vec::new(),
            };
            answer(&mut Plain::new(&mut proxy, BUDGET))
        };
        let refused = |said: &[u8]| Answer::Refused(said.to_vec());
        let skipped = b"ab\r\nHTTP/1.0 403 Forbidden\r\n\r\n";
        assert_eq!(answer_to(skipped), refused(b"reason=403 Forbidden"));
        assert_eq!(answer_to(b"garbage\r\n\r\n"), Answer::Silent);
        assert_eq!(answer_to(b"xxxxxxxxxx\r\n"), Answer::Silent);
        assert_eq!(
            answer_to(b"xxxxxxxxxx\r\nHTTP/1.0 403 Forbidden\r\n"),
            refused(b"reason=403 Forbidden")
        );
        assert_eq!(
            answer_to(b"xxxxxxxxxxx\r\nHTTP/1.0 403 Forbidden\r\n"),
            refused(b"non-HTTP response")
        );
        assert_eq!(answer_to(b"HTTP/1.1 200\n\n"), Answer::Open);
        assert_eq!(answer_to(b""), Answer::Silent);
        let said = |bytes: &[u8]| {
            let mut proxy = Proxy {
                reads: [bytes.to_vec()].into(),
                written: Vec::new(),
            };
            open(&mut proxy, b"x").refused
        };
        assert_eq!(
            said(skipped),
            Some(b"HTTP CONNECT failed, reason=403 Forbidden".to_vec())
        );
        assert_eq!(said(b"ab\r\n"), Some(b"HTTP CONNECT timed out".to_vec()));
        assert_eq!(said(b""), Some(b"HTTP CONNECT timed out".to_vec()));
    }

    #[test]
    fn headers_end_at_a_blank_line_or_the_end_and_are_counted() {
        let mut proxy = Proxy {
            reads: [&b"HTTP/1.0 200 OK\r\nX: y\r\n"[..], b"\r\n"]
                .iter()
                .map(|read| read.to_vec())
                .collect(),
            written: Vec::new(),
        };
        let tunnel = open(&mut proxy, b"CONNECT a:1 HTTP/1.0\r\n\r\n");
        assert_eq!(tunnel.refused, None);
        assert_eq!((tunnel.read, tunnel.written), (25, 24));
        let mut proxy = Proxy {
            reads: [b"HTTP/1.0 200 OK\r\n".to_vec()].into(),
            written: Vec::new(),
        };
        assert_eq!(open(&mut proxy, b"x").refused, None, "the end ends them");
        let mut proxy = Proxy {
            reads: [b"HTTP/1.0 200 OK\r\n".to_vec()]
                .into_iter()
                .chain(std::iter::repeat_n(b"X: y\r\n".repeat(1000), 100))
                .collect(),
            written: Vec::new(),
        };
        let tunnel = open(&mut proxy, b"x");
        assert!(tunnel.refused.is_some(), "an endless answer is cut off");
        assert!(tunnel.read <= super::BUDGET + 6000, "{}", tunnel.read);
    }
}
