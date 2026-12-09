//! What `s_client` reads before TLS, from a peer that has not
//! authenticated itself, and what `s_server -WWW` and `-HTTP` read from a
//! client: each `-starttls` dialogue (`oxi_ssl_cli::net::starttls`), a
//! proxy's answer to `CONNECT` (`oxi_ssl_cli::net::proxy`), and a request
//! line and the file it names (`oxi_ssl_cli::net::files`).
//!
//! The server's side of a dialogue is a list of reads, each a length byte
//! and that many bytes, so that a dialogue that looks at one read at a time
//! (XMPP, MySQL, LDAP, telnet) meets every split. The checks are the bounds:
//! a dialogue reads at most its budget and one read more, and what the
//! oracle prints again at the end holds no NUL; a file served lies in the
//! folder.

use std::collections::VecDeque;
use std::io::{Read, Write};

use oxi_ssl_cli::net::files::{self, Answer, Mode, Root};
use oxi_ssl_cli::net::plain::PIECE;
use oxi_ssl_cli::net::{proxy, starttls};

use super::Outcome;

/// A peer that gives the reads of an input and keeps nothing written.
struct Peer(VecDeque<Vec<u8>>);

impl Peer {
    /// The reads of `input`: each a length byte and up to that many bytes.
    fn of(mut input: &[u8]) -> Self {
        let mut reads = VecDeque::new();
        while let Some((&len, rest)) = input.split_first() {
            let take = usize::from(len).min(rest.len());
            reads.push_back(rest[..take].to_vec());
            input = &rest[take..];
        }
        Self(reads)
    }
}

impl Read for Peer {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some(mut read) = self.0.pop_front() else {
            return Ok(0);
        };
        let len = read.len().min(buffer.len());
        buffer[..len].copy_from_slice(&read[..len]);
        if len < read.len() {
            self.0.push_front(read.split_off(len));
        }
        Ok(len)
    }
}

impl Write for Peer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The most one read gives.
const READ: usize = 255;

/// The first byte picks the protocol and whether `-name` is given; the
/// rest is the server's reads.
pub(crate) fn starttls(input: &[u8]) -> Outcome {
    let Some((&pick, rest)) = input.split_first() else {
        return Outcome::Rejected;
    };
    let protocols = starttls::PROTOCOLS;
    let (_, protocol) = protocols[usize::from(pick) % protocols.len()];
    let name: Option<&[u8]> = (pick >= 0x80).then_some(b"name.example");
    let mut err = Vec::new();
    let dialogue = starttls::run(protocol, &mut Peer::of(rest), name, b"127.0.0.1", &mut err);
    if dialogue.read > starttls::BUDGET + READ {
        return Outcome::Mismatch(format!("read {} bytes", dialogue.read));
    }
    if dialogue.echo.contains(&0) || dialogue.echo.len() > PIECE {
        return Outcome::Mismatch("the echo is no line of a C string".into());
    }
    if dialogue.proceed {
        Outcome::Accepted
    } else {
        Outcome::Rejected
    }
}

/// The input is the proxy's reads.
pub(crate) fn proxy_answer(input: &[u8]) -> Outcome {
    let request = proxy::request("example.com", "443", Some(b"user"), Some(b"pass"));
    let tunnel = proxy::open(&mut Peer::of(input), &request);
    if tunnel.read > proxy::BUDGET + READ {
        return Outcome::Mismatch(format!("read {} bytes", tunnel.read));
    }
    if tunnel.refused.is_some() {
        Outcome::Rejected
    } else {
        Outcome::Accepted
    }
}

/// The files the target's folder holds.
pub(crate) const WWW_FILES: [(&str, &str); 2] = [
    ("rust/app-cases/files/keys", "msg.txt"),
    ("rust/app-cases/files/keys", "garbage.pem"),
];

/// The input's lines, cut as `-WWW` cuts them, until one asks for a file,
/// which is answered from the folder the target runs in, under `-WWW`
/// and under `-HTTP`. In the sandbox, which holds [`WWW_FILES`] under
/// `keys/`, an input is accepted when a file is served, always from inside
/// the folder; elsewhere, as in the seed tests, when its answers keep the
/// rules, since that folder holds no files of the target's.
pub(crate) fn www_request(input: &[u8]) -> Outcome {
    let Ok(root) = std::env::current_dir().and_then(Root::new) else {
        return Outcome::Rejected;
    };
    let Ok(real_root) = std::env::current_dir().and_then(std::fs::canonicalize) else {
        return Outcome::Rejected;
    };
    let mut asked = None;
    for line in input
        .split_inclusive(|&byte| byte == b'\n')
        .flat_map(|line| line.chunks(files::LINE))
    {
        if files::is_request(line) {
            asked = Some(line);
            break;
        }
    }
    let Some(line) = asked else {
        return Outcome::Rejected;
    };
    let mut outcome = if crate::sandbox::inside() {
        Outcome::Rejected
    } else {
        Outcome::Accepted
    };
    for mode in [Mode::Www, Mode::Http] {
        match files::answer(mode, &root, line, false) {
            Answer::File { name, .. } => {
                let path = real_root.join(oxi_ssl_cli::opts::path(&name));
                let inside =
                    std::fs::canonicalize(&path).is_ok_and(|real| real.starts_with(&real_root));
                if !inside {
                    return Outcome::Mismatch(format!(
                        "served {} from outside the folder",
                        String::from_utf8_lossy(&name)
                    ));
                }
                outcome = Outcome::Accepted;
            }
            Answer::Refused(text) if !text.ends_with(b"\r\n") => {
                return Outcome::Mismatch("a refusal without its line end".into());
            }
            Answer::Refused(_) | Answer::Stats => {}
        }
    }
    outcome
}

/// Reads, each its length then its bytes.
fn reads(parts: &[&[u8]]) -> Vec<u8> {
    let mut input = Vec::new();
    for part in parts {
        for chunk in part.chunks(READ) {
            input.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX));
            input.extend_from_slice(chunk);
        }
    }
    input
}

/// A dialogue of each protocol that goes on to TLS, and some that fail.
pub(crate) fn starttls_seeds() -> Vec<Vec<u8>> {
    let pick = |name: &str| {
        starttls::PROTOCOLS
            .iter()
            .position(|(known, _)| *known == name)
            .and_then(|at| u8::try_from(at).ok())
            .unwrap_or(0)
    };
    let features =
        b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>";
    let mysql =
        b"\x1a\x00\x00\x00\x0a8.0\x00\x07\x00\x00\x0012345678\x00\xff\xff\x21\x02\x00\xff\xff\x15";
    let dialogues: Vec<(&str, Vec<&[u8]>)> = vec![
        (
            "smtp",
            vec![b"220 mx\r\n", b"250-mx\r\n250 STARTTLS\r\n", b"220 go\r\n"],
        ),
        (
            "lmtp",
            vec![b"220-a\r\n220 b\r\n", b"250 x\r\n", b"454 no\r\n"],
        ),
        ("pop3", vec![b"+OK pop\r\n", b"+OK\r\n"]),
        (
            "imap",
            vec![
                b"* OK\r\n",
                b"* CAPABILITY STARTTLS\r\n. OK\r\n",
                b". OK\r\n",
            ],
        ),
        ("ftp", vec![b"220-a\r\n220 b\r\n", b"234 go\r\n"]),
        ("xmpp", vec![b"<stream:stream>", features, b"<proceed/>"]),
        (
            "xmpp-server",
            vec![b"<stream:stream>", &features[..20], &features[20..]],
        ),
        ("telnet", vec![b"\xff\xfd.", b"\xff\xfa.\x01\xff\xf0"]),
        ("irc", vec![b":s 001 n :hi\r\n", b":s 670 n :go\r\n"]),
        ("irc", vec![b":s 421 n STARTTLS :no\r\n"]),
        ("mysql", vec![mysql]),
        ("postgres", vec![b"S"]),
        (
            "nntp",
            vec![b"200 x\r\n", b"101 c\r\nSTARTTLS\r\n.\r\n", b"382 go\r\n"],
        ),
        ("sieve", vec![b"\"STARTTLS\"\r\nOK\r\n", b"OK\r\n"]),
        (
            "ldap",
            vec![b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"],
        ),
        ("ldap", vec![b"\x30\x84\x7f\xff\xff\xff\x02"]),
    ];
    dialogues
        .into_iter()
        .map(|(name, parts)| [vec![pick(name)], reads(&parts)].concat())
        .collect()
}

/// Answers a proxy gives: open, refused, and odd.
pub(crate) fn proxy_seeds() -> Vec<Vec<u8>> {
    [
        &b"HTTP/1.0 200 Connection established\r\n\r\n"[..],
        b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nX: y\r\nZ: w\r\n\r\n",
        b"http/1.0 200 OK\r\n\r\n",
    ]
    .iter()
    .map(|answer| reads(&[answer]))
    .collect()
}

/// Requests for the target's files and requests each answer refuses.
pub(crate) fn www_seeds() -> Vec<Vec<u8>> {
    [
        &b"GET /keys/msg.txt HTTP/1.0\r\n\r\n"[..],
        b"\r\nGET /keys/garbage.pem x\r\n",
        b"GET /keys/../keys/msg.txt HTTP/1.0\r\n",
        b"GET /keys/ HTTP/1.0\r\n",
        b"GET /x..y:z HTTP/1.0\r\n",
        b"GET //etc/hostname HTTP/1.0\r\n",
        b"GET /. HTTP/1.0\r\n",
        b"GET /stats HTTP/1.0\r\n",
        b"GET /keys/msg.txt\r\n",
        b"POST /msg.txt HTTP/1.0\r\nGET /a\0b HTTP/1.0\r\n",
    ]
    .iter()
    .map(|request| request.to_vec())
    .collect()
}
