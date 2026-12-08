//! `s_client -starttls`: the protocol's own dialogue that asks the server
//! to switch to TLS, for each protocol 4.1.1 offers, run before the
//! handshake on the same socket.
//!
//! Each dialogue is the oracle's as it shows on the wire and on stderr
//! (docs/research/cli-s-client-server.md, "STARTTLS"): what it sends, how
//! it reads the server's lines, what it looks for in them, what it says
//! when it does not find it, and whether it then goes on to TLS anyway.
//! What the server sends is read through [`Plain`], in lines of at most
//! [`super::plain::PIECE`] bytes and [`BUDGET`] bytes in all.
//!
//! The oracle prints one buffer of the dialogue again when the session
//! ends (the last line of the capability list, for most protocols); a
//! dialogue gives that back as [`Dialogue::echo`].

use std::io::{Read, Write};

use super::plain::{Plain, TooMuch, c_str, contains};

/// The most bytes a server may send before TLS. The oracle reads as long
/// as the server sends.
pub const BUDGET: usize = 1 << 20;

/// A protocol `-starttls` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// SMTP (RFC 3207): `EHLO`, then `STARTTLS`.
    Smtp,
    /// POP3 (RFC 2595 §4): `STLS`.
    Pop3,
    /// IMAP (RFC 2595 §3.1): `CAPABILITY`, then `STARTTLS`.
    Imap,
    /// FTP (RFC 4217 §4): `AUTH TLS`.
    Ftp,
    /// XMPP between a client and a server (RFC 6120 §5).
    Xmpp,
    /// XMPP between two servers.
    XmppServer,
    /// Telnet's START_TLS option (RFC 2946).
    Telnet,
    /// IRC's `STARTTLS` command and its numerics 670 and 691.
    Irc,
    /// MySQL's SSL request after the server's handshake packet.
    Mysql,
    /// PostgreSQL's SSLRequest.
    Postgres,
    /// LMTP (RFC 2033): `LHLO`, then `STARTTLS`.
    Lmtp,
    /// NNTP (RFC 4642): `CAPABILITIES`, then `STARTTLS`.
    Nntp,
    /// ManageSieve (RFC 5804 §2.2): `STARTTLS`.
    Sieve,
    /// LDAP's StartTLS extended operation (RFC 4511 §4.14).
    Ldap,
}

/// The protocols by name, in the order the oracle lists them.
pub const PROTOCOLS: [(&str, Protocol); 14] = [
    ("smtp", Protocol::Smtp),
    ("pop3", Protocol::Pop3),
    ("imap", Protocol::Imap),
    ("ftp", Protocol::Ftp),
    ("xmpp", Protocol::Xmpp),
    ("xmpp-server", Protocol::XmppServer),
    ("telnet", Protocol::Telnet),
    ("irc", Protocol::Irc),
    ("mysql", Protocol::Mysql),
    ("postgres", Protocol::Postgres),
    ("lmtp", Protocol::Lmtp),
    ("nntp", Protocol::Nntp),
    ("sieve", Protocol::Sieve),
    ("ldap", Protocol::Ldap),
];

impl Protocol {
    /// The protocol `name` names, exactly as the oracle spells it.
    pub fn parse(name: &[u8]) -> Option<Self> {
        PROTOCOLS
            .iter()
            .find(|(known, _)| known.as_bytes() == name)
            .map(|&(_, protocol)| protocol)
    }
}

/// What a dialogue did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Dialogue {
    /// Whether the client goes on to TLS.
    pub proceed: bool,
    /// What the oracle prints again on stderr when the session ends.
    pub echo: Vec<u8>,
    /// The bytes read, which the oracle counts among the handshake's.
    pub read: usize,
    /// The bytes written, counted likewise.
    pub written: usize,
}

/// `Didn't find STARTTLS in server response, trying anyway...`
const NOT_FOUND: &[u8] = b"Didn't find STARTTLS in server response, trying anyway...\n";

/// The XMPP namespace of STARTTLS (RFC 6120 §5.4.2.1), quoted either way.
const XMPP_STARTTLS: [&[u8]; 2] = [
    b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'",
    b"<starttls xmlns=\"urn:ietf:params:xml:ns:xmpp-tls\"",
];

/// Telnet's IAC DO START_TLS (RFC 2946 §2).
const TELNET_DO: [u8; 3] = [255, 253, 46];
/// IAC WILL START_TLS.
const TELNET_WILL: [u8; 3] = [255, 251, 46];
/// IAC SB START_TLS FOLLOWS IAC SE.
const TELNET_FOLLOWS: [u8; 6] = [255, 250, 46, 1, 255, 240];

/// PostgreSQL's SSLRequest: length 8 and the code 80877103.
const POSTGRES_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

/// MySQL's SSL request, as the oracle sends it: a 32-byte packet, sequence
/// 1, its capability flags (`CLIENT_SSL` among them), a 16 MiB packet
/// limit, the character set 0x21, and 23 zero bytes.
const MYSQL_SSL_REQUEST: [u8; 36] = [
    32, 0, 0, 1, 0x85, 0xae, 0x7f, 0, 0, 0, 0, 1, 0x21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// MySQL's `CLIENT_SSL` capability.
const MYSQL_CLIENT_SSL: u16 = 0x0800;

/// LDAP's ExtendedRequest for StartTLS (RFC 4511 §4.14.1), message 1.
const LDAP_START_TLS: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";

/// Runs `protocol`'s dialogue over `stream`, saying on `err` what the
/// oracle says. `name` is `-name`'s value, and `host` the host `-connect`
/// names, which XMPP's stream header takes when `-name` is not given.
pub fn run<S: Read + Write>(
    protocol: Protocol,
    stream: &mut S,
    name: Option<&[u8]>,
    host: &[u8],
    err: &mut dyn Write,
) -> Dialogue {
    let mut plain = Plain::new(stream, BUDGET);
    let result = converse(protocol, &mut plain, name, host, err);
    let (proceed, echo) = match result {
        Ok(Step::Proceed(echo)) => (true, echo),
        Ok(Step::Stop) => (false, Vec::new()),
        Err(TooMuch) => {
            let _ = err.write_all(b"STARTTLS failed: the server sent more than 1 MiB\n");
            (false, Vec::new())
        }
    };
    Dialogue {
        proceed,
        echo: c_str(&echo).to_vec(),
        read: plain.read,
        written: plain.written,
    }
}

/// How a dialogue ends.
enum Step {
    /// Go on to TLS; the buffer the oracle prints at the end.
    Proceed(Vec<u8>),
    /// End the command.
    Stop,
}

fn converse<S: Read + Write>(
    protocol: Protocol,
    plain: &mut Plain<'_, S>,
    name: Option<&[u8]>,
    host: &[u8],
    err: &mut dyn Write,
) -> Result<Step, TooMuch> {
    let mut say = |text: &[u8]| {
        let _ = err.write_all(text);
    };
    match protocol {
        Protocol::Smtp | Protocol::Lmtp => {
            continued(plain)?;
            let hello: &[u8] = if protocol == Protocol::Smtp {
                b"EHLO "
            } else {
                b"LHLO "
            };
            let name = name.unwrap_or(b"mail.example.com");
            plain.send(&[hello, name, b"\r\n"].concat());
            let (found, last) = scan(plain, b"STARTTLS", |line| {
                line.len() > 3 && line.get(3) == Some(&b'-')
            })?;
            if !found {
                say(NOT_FOUND);
            }
            plain.send(b"STARTTLS\r\n");
            plain.line()?;
            Ok(Step::Proceed(last))
        }
        Protocol::Pop3 => {
            let greeting = plain.line()?;
            plain.send(b"STLS\r\n");
            let reply = plain.line()?;
            // The oracle ends its copy of the greeting at the reply's length.
            let echo = greeting.get(..reply.len()).unwrap_or(&greeting).to_vec();
            Ok(Step::Proceed(echo))
        }
        Protocol::Imap => {
            plain.line()?;
            plain.send(b". CAPABILITY\r\n");
            let (found, last) = scan(plain, b"STARTTLS", |line| {
                line.len() > 3 && line.first() != Some(&b'.')
            })?;
            if !found {
                say(NOT_FOUND);
            }
            plain.send(b". STARTTLS\r\n");
            plain.line()?;
            Ok(Step::Proceed(last))
        }
        Protocol::Ftp => {
            let last = continued(plain)?;
            plain.send(b"AUTH TLS\r\n");
            plain.line()?;
            Ok(Step::Proceed(last))
        }
        Protocol::Xmpp | Protocol::XmppServer => {
            let kind: &[u8] = if protocol == Protocol::Xmpp {
                b"client"
            } else {
                b"server"
            };
            let to = name.unwrap_or(host);
            plain.send(
                &[
                    b"<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:".as_slice(),
                    kind,
                    b"' to='",
                    to,
                    b"' version='1.0'>",
                ]
                .concat(),
            );
            // Each read is looked at alone, as the oracle looks at it.
            loop {
                let chunk = plain.chunk()?;
                if chunk.is_empty() {
                    return Ok(Step::Stop);
                }
                if XMPP_STARTTLS.iter().any(|needle| contains(&chunk, needle)) {
                    break;
                }
            }
            plain.send(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
            let reply = plain.chunk()?;
            Ok(if contains(&reply, b"<proceed") {
                Step::Proceed(Vec::new())
            } else {
                Step::Stop
            })
        }
        Protocol::Telnet => {
            if plain.chunk()? != TELNET_DO {
                return Ok(Step::Stop);
            }
            plain.send(&TELNET_WILL);
            plain.send(&TELNET_FOLLOWS);
            Ok(if plain.chunk()? == TELNET_FOLLOWS {
                Step::Proceed(Vec::new())
            } else {
                Step::Stop
            })
        }
        Protocol::Irc => {
            plain.send(b"STARTTLS\r\n");
            loop {
                let line = plain.line()?;
                let Some(numeric) = irc_numeric(&line) else {
                    break;
                };
                match numeric {
                    670 => return Ok(Step::Proceed(line)),
                    691 => {
                        say(b"STARTTLS negotiation failed: ");
                        break;
                    }
                    421 => {
                        say(&[b"STARTTLS not supported: ".as_slice(), c_str(&line)].concat());
                        break;
                    }
                    _ => {}
                }
            }
            say(b"Server does not support STARTTLS.\n");
            Ok(Step::Stop)
        }
        Protocol::Mysql => {
            let packet = plain.chunk()?;
            match mysql_greeting(&packet) {
                Ok(()) => {
                    plain.send(&MYSQL_SSL_REQUEST);
                    Ok(Step::Proceed(Vec::new()))
                }
                Err(line) => {
                    say(line);
                    Ok(Step::Stop)
                }
            }
        }
        Protocol::Postgres => {
            plain.send(&POSTGRES_SSL_REQUEST);
            Ok(if plain.chunk()? == b"S" {
                Step::Proceed(Vec::new())
            } else {
                Step::Stop
            })
        }
        Protocol::Nntp => {
            plain.line()?;
            plain.send(b"CAPABILITIES\r\n");
            let first = plain.line()?;
            let mut found = false;
            if contains(&first, b"101") {
                found = scan(plain, b"STARTTLS", |line| {
                    line.len() > 1 && line.first() != Some(&b'.')
                })?
                .0;
            }
            if !found {
                say(NOT_FOUND);
            }
            plain.send(b"STARTTLS\r\n");
            let reply = plain.chunk()?;
            if contains(&reply, b"382") {
                Ok(Step::Proceed(reply))
            } else {
                say(&[b"STARTTLS failed: ".as_slice(), c_str(&reply)].concat());
                Ok(Step::Stop)
            }
        }
        Protocol::Sieve => {
            let (found, _) = scan(plain, b"\"STARTTLS\"", |line| {
                line.len() > 3 && !line.starts_with(b"OK")
            })?;
            if !found {
                say(NOT_FOUND);
            }
            plain.send(b"STARTTLS\r\n");
            let reply = plain.chunk()?;
            if reply.is_empty() {
                say(b"STARTTLS failed: ");
                Ok(Step::Stop)
            } else if reply.starts_with(b"OK") {
                Ok(Step::Proceed(reply))
            } else {
                say(&[b"STARTTLS not supported: ".as_slice(), c_str(&reply)].concat());
                Ok(Step::Stop)
            }
        }
        Protocol::Ldap => {
            plain.send(LDAP_START_TLS);
            let reply = plain.chunk()?;
            match ldap_result(&reply) {
                Ok(0) => Ok(Step::Proceed(Vec::new())),
                Ok(code) => {
                    say(format!("STARTTLS failed, LDAP Result Code: {code}\n").as_bytes());
                    Ok(Step::Stop)
                }
                Err(why) => {
                    say(why);
                    say(b"ldap_ExtendedResponse_parse failed\n");
                    Ok(Step::Stop)
                }
            }
        }
    }
}

/// Reads lines while `more` holds of the line just read, and returns the
/// last: an SMTP or FTP greeting, whose lines go on while their fourth
/// byte is `-`.
fn continued<S: Read + Write>(plain: &mut Plain<'_, S>) -> Result<Vec<u8>, TooMuch> {
    loop {
        let line = plain.line()?;
        if !(line.len() > 3 && line.get(3) == Some(&b'-')) {
            return Ok(line);
        }
    }
}

/// Reads lines while `more` holds of the line just read: whether any held
/// `needle`, and the last line.
fn scan<S: Read + Write>(
    plain: &mut Plain<'_, S>,
    needle: &[u8],
    more: impl Fn(&[u8]) -> bool,
) -> Result<(bool, Vec<u8>), TooMuch> {
    let mut found = false;
    loop {
        let line = plain.line()?;
        found |= contains(&line, needle);
        if !more(&line) {
            return Ok((found, line));
        }
    }
}

/// The numeric of an IRC line, read as C's `sscanf(line, "%*s %d")` reads
/// it: past white space, a word, white space, then a signed decimal
/// number, taken modulo 2^32 as `int` keeps a `long`; `None` when no
/// number follows the word.
pub fn irc_numeric(line: &[u8]) -> Option<i32> {
    let line = c_str(line);
    let is_space = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r');
    let rest = line.get(line.iter().position(|b| !is_space(b))?..)?;
    let rest = rest.get(rest.iter().position(is_space)?..)?;
    let rest = rest.get(rest.iter().position(|b| !is_space(b))?..)?;
    let (negative, digits) = match rest.first() {
        Some(b'-') => (true, rest.get(1..)?),
        Some(b'+') => (false, rest.get(1..)?),
        _ => (false, rest),
    };
    let count = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if count == 0 {
        return None;
    }
    // `strtol` saturates at the bounds of a 64-bit `long`.
    let mut value: i64 = 0;
    for &digit in digits.get(..count)? {
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(digit - b'0'));
    }
    if negative {
        value = value.saturating_neg();
    }
    let low = u32::try_from(value.rem_euclid(1 << 32)).ok()?;
    Some(i32::from_ne_bytes(low.to_ne_bytes()))
}

/// Checks MySQL's initial handshake packet (protocol version 10) as the
/// oracle checks it, in its order: its length, the length its header
/// claims, the protocol version, the server version's end, the
/// capability flags' place, and `CLIENT_SSL` among them.
///
/// # Errors
///
/// The line the oracle prints for the first check that fails.
pub fn mysql_greeting(packet: &[u8]) -> Result<(), &'static [u8]> {
    if packet.len() < 21 {
        return Err(b"MySQL packet too short.\n");
    }
    let claimed = packet
        .get(..3)
        .map(|len| usize::from(len[0]) | usize::from(len[1]) << 8 | usize::from(len[2]) << 16)
        .unwrap_or(0);
    if claimed + 4 != packet.len() {
        return Err(b"MySQL packet length does not match.\n");
    }
    if packet.get(4) != Some(&10) {
        return Err(b"Only MySQL protocol version 10 is supported.\n");
    }
    let body = packet.get(5..).unwrap_or_default();
    let Some(end) = body.iter().position(|&byte| byte == 0) else {
        return Err(b"Cannot confirm server version. ");
    };
    // The thread ID, 8 bytes of the challenge, a filler, then the low
    // two bytes of the capability flags.
    let flags = end + 1 + 4 + 8 + 1;
    let Some(&[low, high]) = body.get(flags..flags + 2) else {
        return Err(b"MySQL server handshake packet is broken.\n");
    };
    if u16::from_le_bytes([low, high]) & MYSQL_CLIENT_SSL == 0 {
        return Err(b"MySQL server does not support SSL.\n");
    }
    Ok(())
}

/// The result code of an LDAP ExtendedResponse (RFC 4511 §4.12), read as
/// the oracle reads it: a SEQUENCE whose definite length fits the bytes
/// read, holding an INTEGER message ID, then an `[APPLICATION 24]`
/// ExtendedResponse that fits, whose first element is the ENUMERATED
/// result code of one byte or more, taken unsigned.
///
/// # Errors
///
/// The line the oracle prints for what it does not find.
pub fn ldap_result(reply: &[u8]) -> Result<u64, &'static [u8]> {
    const UNEXPECTED: &[u8] = b"Unexpected LDAP response\n";
    let (tag, message, _) = element(reply).ok_or(UNEXPECTED)?;
    if tag != 0x30 {
        return Err(UNEXPECTED);
    }
    let (tag, _, rest) = element(message).ok_or(b"No MessageID\n".as_slice())?;
    if tag != 0x02 {
        return Err(b"No MessageID\n");
    }
    let (tag, response, _) = element(rest).ok_or(b"Not ExtendedResponse\n".as_slice())?;
    if tag != 0x78 {
        return Err(b"Not ExtendedResponse\n");
    }
    let (tag, code, _) = element(response).ok_or(b"Not LDAPResult\n".as_slice())?;
    if tag != 0x0a || code.is_empty() {
        return Err(b"Not LDAPResult\n");
    }
    Ok(code
        .iter()
        .fold(0u64, |value, &byte| value << 8 | u64::from(byte)))
}

/// One BER element of `bytes` with a definite length of at most four
/// octets that fits: its tag, its contents, and what follows it.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let octets = rest.get(..count)?;
        let len = octets
            .iter()
            .fold(0usize, |len, &octet| len << 8 | usize::from(octet));
        (len, rest.get(count..)?)
    };
    let contents = rest.get(..len)?;
    Some((tag, contents, rest.get(len..)?))
}

#[cfg(test)]
mod tests;
