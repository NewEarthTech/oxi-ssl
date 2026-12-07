//! `-msg` and `-msgfile`: each record header, inner content type, and
//! message a connection sends or receives, from the TLS library's message
//! callback, printed as OpenSSL 4.1.1's `s_client` and `s_server` print
//! them: a line naming the direction, the version, the type, the length
//! and, for an alert or a handshake message, what it is; then the bytes in
//! hex, sixteen to a line (docs/research/cli-s-client-server.md).
//!
//! The lines go to stdout, whatever `-quiet` or `-brief` say, or to the
//! `-msgfile` file, which the command opens and empties as it reads the
//! option, with or without `-msg`. The callback runs inside the
//! connection's calls, so the lines for stdout wait in the log until the
//! command writes them out with [`drain`], before anything it prints after
//! that call.

use std::fs::File;
use std::io::Write;
use std::sync::{Arc, Mutex};

use oxi_ssl::tls::{Direction, Message, MessageCallback, MessageKind};

/// Where the lines go.
enum Target {
    /// Held for stdout.
    Stdout(Vec<u8>),
    File(File),
}

/// The message callback of `-msg`.
pub struct MsgLog(Mutex<Target>);

impl MessageCallback for MsgLog {
    fn message(&self, message: &Message<'_>) {
        let text = render(message);
        match self.0.lock().as_deref_mut() {
            Ok(Target::Stdout(lines)) => lines.extend_from_slice(&text),
            Ok(Target::File(file)) => {
                let _ = file.write_all(&text);
            }
            Err(_) => {}
        }
    }
}

/// `-msg` and `-msgfile` as read.
#[derive(Default)]
pub struct MsgOptions {
    on: bool,
    file: Option<File>,
}

impl MsgOptions {
    /// Records `-msg` or `-msgfile`, and returns whether `name` was one.
    /// `-msgfile` creates its file, or empties it, where it stands, as the
    /// oracle does.
    ///
    /// # Errors
    ///
    /// The oracle's line for a file that does not open.
    pub fn option(&mut self, name: &str, value: &[u8]) -> Result<bool, Vec<u8>> {
        match name {
            "msg" => self.on = true,
            "msgfile" => {
                let file = File::create(crate::opts::path(value)).map_err(|_| {
                    let mut line = b"Error writing file ".to_vec();
                    line.extend_from_slice(value);
                    line
                })?;
                self.file = Some(file);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The callback, with `-msg`; it takes the `-msgfile` file.
    pub fn log(&mut self) -> Option<Arc<MsgLog>> {
        if !self.on {
            return None;
        }
        let target = match self.file.take() {
            Some(file) => Target::File(file),
            None => Target::Stdout(Vec::new()),
        };
        Some(Arc::new(MsgLog(Mutex::new(target))))
    }
}

/// Writes the lines `log` holds for stdout to `out`.
pub fn drain(log: Option<&MsgLog>, out: &mut dyn Write) {
    let Some(log) = log else {
        return;
    };
    let lines = match log.0.lock().as_deref_mut() {
        Ok(Target::Stdout(lines)) => std::mem::take(lines),
        _ => return,
    };
    if !lines.is_empty() {
        let _ = out.write_all(&lines);
    }
}

/// OpenSSL's names of the versions it prints.
fn version_name(version: u16) -> Option<&'static str> {
    Some(match version {
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        0xfeff => "DTLS 1.0",
        0xfefd => "DTLS 1.2",
        0xfefc => "DTLS 1.3",
        0x0100 => "DTLS 1.0 (bad)",
        _ => return None,
    })
}

/// The type's name, and its number as OpenSSL's callback numbers it: the
/// content type, or 256 and 257 for its two pseudo types.
fn kind_name(kind: MessageKind) -> (&'static str, u16) {
    match kind {
        MessageKind::RecordHeader => ("RecordHeader", 256),
        MessageKind::InnerContentType => ("InnerContent", 257),
        MessageKind::ChangeCipherSpec => ("ChangeCipherSpec", 20),
        MessageKind::Alert => ("Alert", 21),
        MessageKind::Handshake => ("Handshake", 22),
        _ => ("???", 0),
    }
}

/// The handshake message names `-msg` prints; the oracle refuses a type
/// it does not expect before its callback sees it, so every other type
/// prints as `???`.
fn handshake_name(message_type: u8) -> &'static str {
    match message_type {
        0 => "HelloRequest",
        1 => "ClientHello",
        2 => "ServerHello",
        4 => "NewSessionTicket",
        5 => "EndOfEarlyData",
        8 => "EncryptedExtensions",
        11 => "Certificate",
        12 => "ServerKeyExchange",
        13 => "CertificateRequest",
        14 => "ServerHelloDone",
        15 => "CertificateVerify",
        16 => "ClientKeyExchange",
        20 => "Finished",
        22 => "CertificateStatus",
        24 => "KeyUpdate",
        _ => "???",
    }
}

fn alert_level(level: u8) -> &'static str {
    match level {
        1 => "warning",
        2 => "fatal",
        _ => "???",
    }
}

/// The alert names 4.1.1's `-msg` prints, by code; it prints `???` for
/// every other code, `general_error` (117) and `no_application_protocol`
/// (120) among them.
fn alert_name(description: u8) -> &'static str {
    match description {
        0 => "close_notify",
        1 => "end_of_early_data",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        21 => "decryption_failed",
        22 => "record_overflow",
        30 => "decompression_failure",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        60 => "export_restriction",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        100 => "no_renegotiation",
        109 => "missing_extension",
        110 => "unsupported_extension",
        111 => "certificate_unobtainable",
        112 => "unrecognized_name",
        113 => "bad_certificate_status_response",
        114 => "bad_certificate_hash_value",
        115 => "unknown_psk_identity",
        116 => "certificate_required",
        _ => "???",
    }
}

/// One report as `-msg` prints it. A version the oracle has no name for
/// replaces the version and type with its numbers, and drops the detail.
pub fn render(message: &Message<'_>) -> Vec<u8> {
    let bytes = message.bytes;
    let (name, number) = kind_name(message.kind);
    let mut text = String::from(match message.direction {
        Direction::Sent => ">>> ",
        Direction::Received => "<<< ",
    });
    match version_name(message.version) {
        Some(version) => {
            text.push_str(&format!("{version}, {name} [length {:04x}]", bytes.len()));
            match (message.kind, bytes) {
                (MessageKind::Alert, [level, description]) => text.push_str(&format!(
                    ", {} {}",
                    alert_level(*level),
                    alert_name(*description)
                )),
                (MessageKind::Handshake, [message_type, ..]) => {
                    text.push_str(", ");
                    text.push_str(handshake_name(*message_type));
                }
                _ => {}
            }
        }
        None => text.push_str(&format!(
            "Not TLS data or unknown version (version={}, content_type={number}) [length {:04x}]",
            message.version,
            bytes.len()
        )),
    }
    text.push('\n');
    for line in bytes.chunks(16) {
        text.push_str("   ");
        for byte in line {
            text.push_str(&format!(" {byte:02x}"));
        }
        text.push('\n');
    }
    text.into_bytes()
}

#[cfg(test)]
mod tests {
    use oxi_ssl::tls::{Direction, Message, MessageKind};

    use super::{MsgOptions, drain, render};

    fn line(direction: Direction, version: u16, kind: MessageKind, bytes: &[u8]) -> String {
        String::from_utf8(render(&Message {
            direction,
            version,
            kind,
            bytes,
        }))
        .expect("text")
    }

    #[test]
    fn each_kind_prints_as_the_oracle_prints_it() {
        // Lines from 4.1.1's s_client -msg and s_server -msg.
        assert_eq!(
            line(
                Direction::Sent,
                0x0301,
                MessageKind::RecordHeader,
                &[0x16, 3, 1, 5, 0xbe]
            ),
            ">>> TLS 1.0, RecordHeader [length 0005]\n    16 03 01 05 be\n"
        );
        assert_eq!(
            line(
                Direction::Received,
                0x0304,
                MessageKind::InnerContentType,
                &[0x16]
            ),
            "<<< TLS 1.3, InnerContent [length 0001]\n    16\n"
        );
        assert_eq!(
            line(Direction::Sent, 0x0304, MessageKind::ChangeCipherSpec, &[1]),
            ">>> TLS 1.3, ChangeCipherSpec [length 0001]\n    01\n"
        );
        assert_eq!(
            line(Direction::Sent, 0x0304, MessageKind::Alert, &[2, 48]),
            ">>> TLS 1.3, Alert [length 0002], fatal unknown_ca\n    02 30\n"
        );
        assert_eq!(
            line(Direction::Received, 0x0303, MessageKind::Alert, &[1, 0]),
            "<<< TLS 1.2, Alert [length 0002], warning close_notify\n    01 00\n"
        );
        assert_eq!(
            line(Direction::Received, 0x0304, MessageKind::Alert, &[3, 0x99]),
            "<<< TLS 1.3, Alert [length 0002], ??? ???\n    03 99\n"
        );
        assert_eq!(
            line(Direction::Received, 0x0302, MessageKind::Alert, &[2, 70]),
            "<<< TLS 1.1, Alert [length 0002], fatal protocol_version\n    02 46\n"
        );
        assert_eq!(
            line(
                Direction::Received,
                0x0304,
                MessageKind::Handshake,
                &[24, 0, 0, 1, 1]
            ),
            "<<< TLS 1.3, Handshake [length 0005], KeyUpdate\n    18 00 00 01 01\n"
        );
    }

    #[test]
    fn dumps_run_sixteen_bytes_to_a_line_and_lengths_widen_past_ffff() {
        let message: Vec<u8> = (0..=20).collect();
        assert_eq!(
            line(Direction::Sent, 0x0303, MessageKind::Handshake, &message),
            ">>> TLS 1.2, Handshake [length 0015], HelloRequest\n    00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f\n    10 11 12 13 14\n"
        );
        let mut certificate = vec![11u8; 0x18826];
        certificate[1] = 1;
        let text = line(
            Direction::Received,
            0x0304,
            MessageKind::Handshake,
            &certificate,
        );
        assert!(
            text.starts_with("<<< TLS 1.3, Handshake [length 18826], Certificate\n"),
            "{}",
            &text[..60]
        );
        assert_eq!(text.lines().count(), 1 + 0x18826_usize.div_ceil(16));
    }

    #[test]
    fn versions_without_a_name_print_their_numbers() {
        assert_eq!(
            line(
                Direction::Received,
                0x0300,
                MessageKind::RecordHeader,
                &[0x15, 3, 0, 0, 2]
            ),
            "<<< Not TLS data or unknown version (version=768, content_type=256) [length 0005]\n    15 03 00 00 02\n"
        );
        assert_eq!(
            line(Direction::Sent, 0x0300, MessageKind::Alert, &[2, 70]),
            ">>> Not TLS data or unknown version (version=768, content_type=21) [length 0002]\n    02 46\n"
        );
        for (version, name) in [
            (0xfeff, "DTLS 1.0"),
            (0xfefd, "DTLS 1.2"),
            (0xfefc, "DTLS 1.3"),
            (0x0100, "DTLS 1.0 (bad)"),
        ] {
            assert!(
                line(
                    Direction::Received,
                    version,
                    MessageKind::RecordHeader,
                    &[0; 5]
                )
                .starts_with(&format!("<<< {name}, RecordHeader")),
                "{version:04x}"
            );
        }
    }

    #[test]
    fn every_name_the_oracle_prints_and_question_marks_for_the_rest() {
        let named: Vec<u8> = (0..=255u8)
            .filter(|&code| super::alert_name(code) != "???")
            .collect();
        assert_eq!(
            named,
            [
                0, 1, 10, 20, 21, 22, 30, 40, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 60, 70, 71,
                80, 86, 90, 100, 109, 110, 111, 112, 113, 114, 115, 116
            ]
        );
        assert_eq!(super::alert_name(120), "???");
        let named: Vec<(u8, &str)> = (0..=255u8)
            .map(|code| (code, super::handshake_name(code)))
            .filter(|(_, name)| *name != "???")
            .collect();
        assert_eq!(
            named,
            [
                (0, "HelloRequest"),
                (1, "ClientHello"),
                (2, "ServerHello"),
                (4, "NewSessionTicket"),
                (5, "EndOfEarlyData"),
                (8, "EncryptedExtensions"),
                (11, "Certificate"),
                (12, "ServerKeyExchange"),
                (13, "CertificateRequest"),
                (14, "ServerHelloDone"),
                (15, "CertificateVerify"),
                (16, "ClientKeyExchange"),
                (20, "Finished"),
                (22, "CertificateStatus"),
                (24, "KeyUpdate"),
            ]
        );
        assert_eq!(super::alert_level(0), "???");
    }

    #[test]
    fn msgfile_is_emptied_as_it_is_read_and_written_only_with_msg() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-msgfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("msg.txt");
        std::fs::write(&file, b"old").expect("writes");
        let name = file.to_str().expect("utf-8").as_bytes().to_vec();
        let mut options = MsgOptions::default();
        assert_eq!(options.option("msgfile", &name), Ok(true));
        assert_eq!(std::fs::read(&file).expect("reads"), b"");
        assert!(options.log().is_none(), "no -msg, no callback");
        assert_eq!(options.option("msg", b""), Ok(true));
        let log = options.log().expect("a callback");
        oxi_ssl::tls::MessageCallback::message(
            &*log,
            &Message {
                direction: Direction::Sent,
                version: 0x0303,
                kind: MessageKind::ChangeCipherSpec,
                bytes: &[1],
            },
        );
        let mut stdout = Vec::new();
        drain(Some(&log), &mut stdout);
        assert!(stdout.is_empty(), "the file takes the lines");
        assert_eq!(
            std::fs::read(&file).expect("reads"),
            b">>> TLS 1.2, ChangeCipherSpec [length 0001]\n    01\n"
        );
        let missing = dir.join("missing").join("msg.txt");
        let name = missing.to_str().expect("utf-8").as_bytes().to_vec();
        let mut expected = b"Error writing file ".to_vec();
        expected.extend_from_slice(&name);
        assert_eq!(options.option("msgfile", &name), Err(expected));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lines_for_stdout_wait_until_drained() {
        let mut options = MsgOptions::default();
        assert_eq!(options.option("msg", b""), Ok(true));
        assert_eq!(options.option("connect", b"x"), Ok(false));
        let log = options.log().expect("a callback");
        for bytes in [&[1u8, 0][..], &[2, 40][..]] {
            oxi_ssl::tls::MessageCallback::message(
                &*log,
                &Message {
                    direction: Direction::Received,
                    version: 0x0303,
                    kind: MessageKind::Alert,
                    bytes,
                },
            );
        }
        let mut stdout = Vec::new();
        drain(Some(&log), &mut stdout);
        assert_eq!(
            String::from_utf8(stdout).expect("text"),
            "<<< TLS 1.2, Alert [length 0002], warning close_notify\n    01 00\n<<< TLS 1.2, Alert [length 0002], fatal handshake_failure\n    02 28\n"
        );
        let mut again = Vec::new();
        drain(Some(&log), &mut again);
        assert!(again.is_empty());
    }
}
