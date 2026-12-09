//! Each dialogue against a scripted server: what the client sends, what
//! it says, and whether it goes on to TLS, as the oracle's did against
//! the same scripts (docs/research/cli-s-client-server.md).

use std::collections::VecDeque;
use std::io::{Read, Write};

use super::{Dialogue, Protocol, irc_numeric, ldap_result, mysql_greeting, run};

/// A server that gives `reads` one per read and keeps what the client
/// writes.
struct Script {
    reads: VecDeque<Vec<u8>>,
    written: Vec<u8>,
}

impl Read for Script {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some(mut read) = self.reads.pop_front() else {
            return Ok(0);
        };
        let len = read.len().min(buffer.len());
        buffer[..len].copy_from_slice(&read[..len]);
        if len < read.len() {
            self.reads.push_front(read.split_off(len));
        }
        Ok(len)
    }
}

impl Write for Script {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs `protocol` against a server that sends `reads`, and returns what
/// the client sent, what it said, and the dialogue.
fn talk(protocol: Protocol, reads: &[&[u8]]) -> (Vec<u8>, String, Dialogue) {
    talk_named(protocol, None, reads)
}

fn talk_named(
    protocol: Protocol,
    name: Option<&[u8]>,
    reads: &[&[u8]],
) -> (Vec<u8>, String, Dialogue) {
    let mut script = Script {
        reads: reads.iter().map(|read| read.to_vec()).collect(),
        written: Vec::new(),
    };
    let mut err = Vec::new();
    let dialogue = run(protocol, &mut script, name, b"127.0.0.1", &mut err);
    (
        script.written,
        String::from_utf8_lossy(&err).into_owned(),
        dialogue,
    )
}

const NOT_FOUND: &str = "Didn't find STARTTLS in server response, trying anyway...\n";

#[test]
fn smtp_and_lmtp() {
    let (sent, said, dialogue) = talk(
        Protocol::Smtp,
        &[
            b"220 mx ESMTP\r\n",
            b"250-mx\r\n250 STARTTLS\r\n",
            b"220 go\r\n",
        ],
    );
    assert_eq!(sent, b"EHLO mail.example.com\r\nSTARTTLS\r\n");
    assert_eq!(said, "");
    assert!(dialogue.proceed);
    assert_eq!(dialogue.echo, b"250 STARTTLS\r\n");
    assert_eq!((dialogue.read, dialogue.written), (14 + 22 + 8, 33));
    let (sent, said, dialogue) = talk_named(
        Protocol::Lmtp,
        Some(b"foo.example"),
        &[
            b"220-a\r\n",
            b"220 b\r\n",
            b"250-x\r\n250 starttls\r\n",
            b"454 no\r\n",
        ],
    );
    assert_eq!(sent, b"LHLO foo.example\r\nSTARTTLS\r\n");
    assert_eq!(said, NOT_FOUND, "the match is case-sensitive");
    assert!(dialogue.proceed, "the oracle tries anyway");
    // A short line ends a reply, as the oracle reads it.
    let (sent, _, _) = talk(Protocol::Smtp, &[b"22\r\n", b"25\n", b"220\r\n"]);
    assert_eq!(sent, b"EHLO mail.example.com\r\nSTARTTLS\r\n");
    // What the oracle prints again ends at a NUL, as a C string does.
    let (_, said, dialogue) = talk(
        Protocol::Smtp,
        &[b"220 x\r\n", b"250 STA\0RTTLS\r\n", b"220\r\n"],
    );
    assert_eq!(said, NOT_FOUND);
    assert_eq!(dialogue.echo, b"250 STA");
}

#[test]
fn pop3_imap_and_ftp() {
    let (sent, said, dialogue) = talk(
        Protocol::Pop3,
        &[b"+OK a much longer greeting\r\n", b"+OK\r\n"],
    );
    assert_eq!((sent.as_slice(), said.as_str()), (&b"STLS\r\n"[..], ""));
    assert_eq!(dialogue.echo, b"+OK a", "cut at the reply's length");
    let (sent, said, dialogue) = talk(
        Protocol::Imap,
        &[
            b"* OK imap\r\n",
            b"* CAPABILITY IMAP4rev1\r\n",
            b"a OK\r\n",
            b".x OK\r\n",
            b". OK\r\n",
        ],
    );
    assert_eq!(sent, b". CAPABILITY\r\n. STARTTLS\r\n");
    assert_eq!(said, NOT_FOUND);
    assert_eq!(dialogue.echo, b".x OK\r\n");
    // A line of four bytes goes on; one of three ends the list.
    let (_, said, _) = talk(
        Protocol::Imap,
        &[
            b"* OK\r\n",
            b"ab\r\n",
            b"* CAPABILITY STARTTLS\r\n",
            b"a\r\n",
            b". OK\r\n",
        ],
    );
    assert_eq!(said, "");
    let (sent, _, dialogue) = talk(Protocol::Ftp, &[b"220-a\r\n220 b\r\n", b"234 go\r\n"]);
    assert_eq!(sent, b"AUTH TLS\r\n");
    assert_eq!(dialogue.echo, b"220 b\r\n");
}

#[test]
fn xmpp_looks_at_each_read_alone() {
    let features =
        b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>";
    let (sent, _, dialogue) = talk(
        Protocol::Xmpp,
        &[
            b"<stream:stream>",
            features,
            b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
        ],
    );
    assert_eq!(
        String::from_utf8_lossy(&sent),
        "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client' to='127.0.0.1' version='1.0'><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
    );
    assert!(dialogue.proceed);
    assert!(dialogue.echo.is_empty());
    let (sent, _, dialogue) = talk(Protocol::XmppServer, &[&features[..20], &features[20..]]);
    let sent = String::from_utf8_lossy(&sent);
    assert!(sent.contains("jabber:server"), "{sent}");
    assert!(!sent.contains("<starttls"), "a split element is not found");
    assert!(!dialogue.proceed);
    let (_, said, dialogue) = talk(Protocol::Xmpp, &[features, b"<failure/>"]);
    assert!(!dialogue.proceed);
    assert_eq!(said, "", "the oracle ends silently");
    let other = b"<stream:features><starttls xmlns='urn:example'/></stream:features>";
    let (sent, _, dialogue) = talk(Protocol::Xmpp, &[other, b"<proceed/>"]);
    assert!(!dialogue.proceed, "another namespace is no STARTTLS");
    assert!(!String::from_utf8_lossy(&sent).contains("<starttls"));
    let (sent, _, _) = talk_named(Protocol::Xmpp, Some(b"jabber.example"), &[]);
    let sent = String::from_utf8_lossy(&sent);
    assert!(sent.contains("to='jabber.example'"), "{sent}");
}

#[test]
fn telnet_wants_the_exact_options() {
    let (sent, _, dialogue) = talk(
        Protocol::Telnet,
        &[&[255, 253, 46], &[255, 250, 46, 1, 255, 240]],
    );
    assert_eq!(sent, [255, 251, 46, 255, 250, 46, 1, 255, 240]);
    assert!(dialogue.proceed);
    assert_eq!(dialogue.written, 9);
    let (sent, _, dialogue) = talk(
        Protocol::Telnet,
        &[b"\xff\xfd.xyz", &[255, 250, 46, 1, 255, 240]],
    );
    assert!(
        !dialogue.proceed && sent.is_empty(),
        "DO and more is not DO"
    );
    for reads in [
        &[&b"\xff\xfd.xyz"[..]][..],
        &[b"\xff\xfd"],
        &[b"\xff\xfd.", b"\xff\xfa.\x02\xff\xf0"],
    ] {
        assert!(!talk(Protocol::Telnet, reads).2.proceed, "{reads:?}");
    }
}

#[test]
fn irc_numerics() {
    let (sent, said, dialogue) = talk(
        Protocol::Irc,
        &[b":srv 001 n :hi\r\n", b":srv 670 n :go\r\n"],
    );
    assert_eq!((sent.as_slice(), said.as_str()), (&b"STARTTLS\r\n"[..], ""));
    assert_eq!(dialogue.echo, b":srv 670 n :go\r\n");
    let (_, said, dialogue) = talk(Protocol::Irc, &[b":srv 691 n :fail\r\n"]);
    assert_eq!(
        said,
        "STARTTLS negotiation failed: Server does not support STARTTLS.\n"
    );
    assert!(!dialogue.proceed);
    let (_, said, _) = talk(
        Protocol::Irc,
        &[b":srv 421 n STARTTLS :Unknown command\r\n"],
    );
    assert_eq!(
        said,
        "STARTTLS not supported: :srv 421 n STARTTLS :Unknown command\r\nServer does not support STARTTLS.\n"
    );
    let (_, said, _) = talk(
        Protocol::Irc,
        &[b":srv NOTICE * :hi\r\n", b":srv 670 n\r\n"],
    );
    assert_eq!(
        said, "Server does not support STARTTLS.\n",
        "a line with no numeric ends it"
    );
    assert_eq!(irc_numeric(b":srv 670abc n"), Some(670));
    assert_eq!(irc_numeric(b"  :srv \t +0670 n"), Some(670));
    assert_eq!(
        irc_numeric(b":srv 4294967966 n"),
        Some(670),
        "taken modulo 2^32"
    );
    assert_eq!(irc_numeric(b":srv -1 n"), Some(-1));
    assert_eq!(irc_numeric(b"670\r\n"), None);
    assert_eq!(irc_numeric(b":a :b 670"), None);
    assert_eq!(irc_numeric(b""), None);
}

#[test]
fn mysql_greetings() {
    let greeting =
        b"\x1a\x00\x00\x00\x0a8.0\x00\x07\x00\x00\x0012345678\x00\xff\xff\x21\x02\x00\xff\xff\x15";
    assert_eq!(mysql_greeting(greeting), Ok(()));
    let (sent, said, dialogue) = talk(Protocol::Mysql, &[greeting]);
    assert_eq!(said, "");
    assert!(dialogue.proceed);
    assert_eq!(sent.len(), 36);
    for (packet, line) in [
        (
            &b"\x10\x00\x00\x00\x0aaaaaaaaaaaaaaa"[..],
            &b"MySQL packet too short.\n"[..],
        ),
        // 20 bytes are too few for 4.1.1; the 21 of the case below are enough.
        (
            b"\x10\x00\x00\x00\x0avvvvvvvvvvvvvvv",
            b"MySQL packet too short.\n",
        ),
        (
            b"\x20\x00\x00\x00\x0avvvvvvvvvvvvvvvv",
            b"MySQL packet length does not match.\n",
        ),
        (
            b"\x11\x00\x00\x00\x09vvvvvvvvvvvvvvvv",
            b"Only MySQL protocol version 10 is supported.\n",
        ),
        (
            b"\x11\x00\x00\x00\x0avvvvvvvvvvvvvvvv",
            b"Cannot confirm server version. ",
        ),
        (
            b"\x16\x00\x00\x00\x0avvvvvvvvvvvvvvvv\x00xxxx",
            b"MySQL server handshake packet is broken.\n",
        ),
        (
            b"\x14\x00\x00\x00\x0a8.0\x00\x07\x00\x00\x0012345678\x00\xff\xf7",
            b"MySQL server does not support SSL.\n",
        ),
    ] {
        assert_eq!(mysql_greeting(packet), Err(line), "{packet:?}");
    }
}

#[test]
fn postgres_wants_one_s() {
    let (sent, _, dialogue) = talk(Protocol::Postgres, &[b"S"]);
    assert_eq!(sent, b"\x00\x00\x00\x08\x04\xd2\x16/");
    assert!(dialogue.proceed);
    for reply in [&b"N"[..], b"SS", b"s", b""] {
        assert!(!talk(Protocol::Postgres, &[reply]).2.proceed, "{reply:?}");
    }
}

#[test]
fn nntp_and_sieve() {
    let (sent, said, dialogue) = talk(
        Protocol::Nntp,
        &[b"200 x\r\n", b"101 c\r\nSTARTTLS\r\n.\r\n", b"382 go\r\n"],
    );
    assert_eq!(
        (sent.as_slice(), said.as_str()),
        (&b"CAPABILITIES\r\nSTARTTLS\r\n"[..], "")
    );
    assert_eq!(dialogue.echo, b"382 go\r\n");
    let (_, said, dialogue) = talk(
        Protocol::Nntp,
        &[b"200 x\r\n", b"101 c\r\nSTARTTLS\r\n.\r\n", b"580 no\r\n"],
    );
    assert_eq!(said, "STARTTLS failed: 580 no\r\n");
    assert!(!dialogue.proceed);
    let (_, said, _) = talk(
        Protocol::Nntp,
        &[b"200 x\r\n", b"101 STARTTLS\r\n.\r\n", b"ab382\r\n"],
    );
    assert_eq!(said, NOT_FOUND, "the 101 line is not looked in");
    let (_, said, _) = talk(
        Protocol::Nntp,
        &[b"200 x\r\n", b"100 x\r\nSTARTTLS\r\n.\r\n", b"382\r\n"],
    );
    assert!(
        said.starts_with(NOT_FOUND),
        "without 101 the list is not read: {said}"
    );
    let (sent, said, dialogue) = talk(
        Protocol::Sieve,
        &[b"\"STARTTLS\"\r\nOK\r\n", b"OK \"go\"\r\n"],
    );
    assert_eq!((sent.as_slice(), said.as_str()), (&b"STARTTLS\r\n"[..], ""));
    assert_eq!(dialogue.echo, b"OK \"go\"\r\n");
    let (_, said, _) = talk(Protocol::Sieve, &[b"STARTTLS\r\nOK\r\n", b" OK\r\n"]);
    assert_eq!(said, format!("{NOT_FOUND}STARTTLS not supported:  OK\r\n"));
    let (_, said, _) = talk(Protocol::Sieve, &[b"\"STARTTLS\"\r\nOK\r\n"]);
    assert_eq!(said, "STARTTLS failed: ");
}

#[test]
fn ldap_responses() {
    let ok = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00";
    let (sent, said, dialogue) = talk(Protocol::Ldap, &[ok]);
    assert_eq!(
        sent,
        b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"
    );
    assert_eq!(said, "");
    assert!(dialogue.proceed);
    assert_eq!(
        ldap_result(b"\x30\x08\x02\x01\x01\x78\x03\x0a\x01\xff"),
        Ok(255)
    );
    assert_eq!(
        ldap_result(b"\x30\x09\x02\x01\x01\x78\x04\x0a\x02\x01\x00"),
        Ok(256)
    );
    assert_eq!(
        ldap_result(b"\x30\x81\x08\x02\x01\x01\x78\x03\x0a\x01\x00"),
        Ok(0)
    );
    // A message cut short, and an operation that claims more than its
    // message holds, as 4.1.1 reads them.
    assert_eq!(
        ldap_result(b"\x30\x0c\x02\x01\x01\x78\x07\x0a"),
        Err(&b"Unexpected LDAP response\n"[..])
    );
    assert_eq!(
        ldap_result(b"\x30\x0c\x02\x01\x01\x78\x1e\x0a\x01\x00\x04\x00\x04\x00"),
        Err(&b"Not ExtendedResponse\n"[..])
    );
    assert_eq!(
        ldap_result(b"\x30\x80\x02\x01\x01\x78\x03\x0a\x01\x00\x00\x00"),
        Err(&b"Unexpected LDAP response\n"[..])
    );
    assert_eq!(
        ldap_result(b"\x30\x84\x7f\xff\xff\xff\x02"),
        Err(&b"Unexpected LDAP response\n"[..])
    );
    assert_eq!(
        ldap_result(b"\x30\x05\x04\x01\x01\x78\x00"),
        Err(&b"No MessageID\n"[..])
    );
    assert_eq!(
        ldap_result(b"\x30\x08\x02\x01\x01\x61\x03\x0a\x01\x00"),
        Err(&b"Not ExtendedResponse\n"[..])
    );
    assert_eq!(
        ldap_result(b"\x30\x07\x02\x01\x01\x78\x02\x0a\x00"),
        Err(&b"Not LDAPResult\n"[..])
    );
    let (_, said, dialogue) = talk(
        Protocol::Ldap,
        &[b"\x30\x08\x02\x01\x01\x78\x03\x0a\x01\x02"],
    );
    assert_eq!(said, "STARTTLS failed, LDAP Result Code: 2\n");
    assert!(!dialogue.proceed);
    let (_, said, _) = talk(Protocol::Ldap, &[]);
    assert_eq!(
        said,
        "Unexpected LDAP response\nldap_ExtendedResponse_parse failed\n"
    );
}

#[test]
fn an_endless_server_meets_the_budget() {
    let line = b"250-x\r\n".repeat(1 << 12);
    let reads: Vec<&[u8]> = std::iter::once(&b"220 x\r\n"[..])
        .chain(std::iter::repeat_n(line.as_slice(), 64))
        .collect();
    let (_, said, dialogue) = talk(Protocol::Smtp, &reads);
    assert!(!dialogue.proceed);
    assert_eq!(said, "STARTTLS failed: the server sent more than 1 MiB\n");
    assert!(
        dialogue.read <= super::BUDGET + line.len(),
        "{}",
        dialogue.read
    );
}
