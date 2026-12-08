//! Session files between oxi-ssl and every oracle, TLS 1.3 and TLS 1.2:
//! `openssl s_client -sess_in` resumes against oxi-ssl's server with a
//! session file oxi-ssl's client wrote, 0-RTT data included in TLS 1.3,
//! after `openssl sess_id -text` has read the file; and oxi-ssl's client
//! resumes against `openssl s_server` with a file `s_client -sess_out`
//! wrote. TLS 1.2 runs both by ticket and by session ID.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::thread;

use oxi_ssl::rand::SystemRng;
use oxi_ssl::tls::{
    CertifiedKey, ClientConfig, ClientConfigBuilder, Connection, EarlyData, MemorySessionStore,
    PathVerifier, ProtocolVersion, SavedSession, ServerConfig, ServerConfigBuilder, SessionStore,
    Stream, TicketKey,
};
use oxi_ssl_conformance::Oracle;

use super::support::{
    accept, certificates, connect, feed, fixtures, listen, now, path_str, private_key, scratch,
    start_client, start_server_for, store,
};
use super::{completed, found_oracles, handshake_done, strings};
use oxi_ssl_conformance::CommandDeadline;

/// The server's certificate, an RSA key's, self-signed for `localhost`.
const IDENTITY: &str = "self/rsa_pss_rsae";

const TLS12: &[ProtocolVersion] = &[ProtocolVersion::Tls12];

/// The 0-RTT bytes `s_client` sends oxi-ssl's server.
const EARLY: &[u8] = b"early from a session file\n";

/// The request oxi-ssl's client sends `s_server -www`: as 0-RTT data in
/// TLS 1.3, which the oracle answers.
const REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";

/// The three kinds of session: TLS 1.3, and TLS 1.2 by ticket and by
/// session ID.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Tls13,
    Tls12Ticket,
    Tls12Id,
}

const KINDS: [Kind; 3] = [Kind::Tls13, Kind::Tls12Ticket, Kind::Tls12Id];

impl Kind {
    fn tag(self) -> &'static str {
        match self {
            Self::Tls13 => "tls13",
            Self::Tls12Ticket => "tls12-ticket",
            Self::Tls12Id => "tls12-id",
        }
    }

    fn client(self, sessions: &Arc<MemorySessionStore>) -> ClientConfigBuilder {
        let verifier = PathVerifier::for_servers(store(&format!("{IDENTITY}.pem")));
        let config = ClientConfig::builder(Arc::new(verifier))
            .server_name("localhost")
            .session_store(Arc::clone(sessions) as Arc<dyn SessionStore>);
        match self {
            Self::Tls13 => config.early_data(true),
            Self::Tls12Ticket => config.protocol_versions(TLS12),
            Self::Tls12Id => config.protocol_versions(TLS12).tls12_session_tickets(false),
        }
    }

    fn server(self) -> ServerConfigBuilder {
        let certified = CertifiedKey::new(
            certificates(&format!("{IDENTITY}.pem")),
            private_key(&format!("{IDENTITY}.key")),
        )
        .expect("certified key");
        let config =
            ServerConfig::builder(vec![certified]).ticket_key(TicketKey::new([5; 16], &[6; 32]));
        match self {
            Self::Tls13 => config.max_early_data(16_384),
            Self::Tls12Ticket | Self::Tls12Id => config.protocol_versions(TLS12),
        }
    }

    /// `s_client` or `s_server` options for the version and, for a session
    /// ID, no tickets.
    fn oracle_args(self) -> Vec<String> {
        match self {
            Self::Tls13 => strings(&["-tls1_3"]),
            Self::Tls12Ticket => strings(&["-tls1_2"]),
            Self::Tls12Id => strings(&["-tls1_2", "-no_ticket"]),
        }
    }
}

/// The session the client keeps under `localhost`, of either version.
fn take(store: &MemorySessionStore) -> SavedSession {
    if let Some(ticket) = store.take(Some("localhost")) {
        return SavedSession::Tls13(ticket);
    }
    SavedSession::Tls12(store.take_tls12(Some("localhost")).expect("a session"))
}

/// `openssl sess_id -text` of `file`, which must read it.
fn sess_id_text(oracle: &Oracle, file: &Path) -> String {
    let output = oracle
        .command()
        .args(["sess_id", "-noout", "-text", "-in"])
        .arg(file)
        .output_in_time()
        .expect("sess_id runs");
    assert!(
        output.status.success(),
        "{}: sess_id: {}",
        oracle.version,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Connects oxi-ssl's client to `port`, sends [`REQUEST`], as 0-RTT data
/// when `early` and the session allows it, and reads the page to the
/// server's close_notify: whether it resumed, what became of the 0-RTT
/// data, and the page.
fn fetch(config: Arc<ClientConfig>, port: u16, early: bool) -> (bool, EarlyData, Vec<u8>) {
    let mut connection =
        Connection::client(config, Box::new(SystemRng), now()).expect("client starts");
    if early {
        assert_eq!(connection.send_early_data(REQUEST), Ok(REQUEST.len()));
    }
    let mut tcp = connect(port);
    let mut buf = vec![0u8; 1 << 16];
    let mut page = Vec::new();
    let mut sent = early;
    let mut resent = false;
    loop {
        // Again after the handshake when the server refused the 0-RTT
        // data, which then never reached it.
        let refused = connection.early_data() == EarlyData::Rejected;
        if connection.is_connected() && (!sent || refused) && !resent {
            connection.send(REQUEST).expect("request");
            sent = true;
            resent = refused;
        }
        let output = connection.take_output();
        if !output.is_empty() {
            tcp.write_all(&output).expect("sends");
        }
        loop {
            let read = connection.read(&mut buf);
            if read == 0 {
                break;
            }
            page.extend_from_slice(&buf[..read]);
        }
        if connection.peer_closed() {
            break;
        }
        let read = tcp.read(&mut buf).expect("reads");
        if read == 0 {
            break;
        }
        connection
            .receive(&buf[..read], now())
            .unwrap_or_else(|error| panic!("receive: {error}"));
    }
    (connection.is_resumed(), connection.early_data(), page)
}

/// oxi-ssl's client gets a session from oxi-ssl's server and writes it;
/// `sess_id -text` reads it; `s_client -sess_in` resumes against the same
/// server with it, sending 0-RTT data in TLS 1.3.
#[test]
fn s_client_resumes_with_a_session_file_oxi_ssl_wrote() {
    let test = "s_client_resumes_with_a_session_file_oxi_ssl_wrote";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        let dir = scratch(oracle, "tls13_session_file_oracle");
        for kind in KINDS {
            let what = format!("{} {}", oracle.version, kind.tag());
            let server_config = Arc::new(kind.server().build().expect("server config"));

            // oxi-ssl's own handshake, for the session.
            let session_store = Arc::new(MemorySessionStore::new(8));
            let client_config = Arc::new(kind.client(&session_store).build().expect("client"));
            let (listener, port) = listen();
            let config = Arc::clone(&server_config);
            let server = thread::spawn(move || {
                let mut stream = Stream::accept(config, accept(&listener)).expect("handshake");
                let mut line = [0u8; 5];
                stream.read_exact(&mut line).expect("ping");
                stream.write_all(b"pong\n").expect("pong");
                stream.close().expect("close_notify");
            });
            let mut stream = Stream::connect(client_config, connect(port)).expect("handshake");
            stream.write_all(b"ping\n").expect("ping");
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
            server.join().expect("server thread");
            let saved = take(&session_store);
            let file = dir.join(format!("{}.oxi.pem", kind.tag()));
            std::fs::write(&file, saved.to_pem().expect("PEM").as_bytes()).expect("written");

            // The oracle reads the file.
            let text = sess_id_text(oracle, &file);
            std::fs::write(dir.join(format!("{}.oxi.txt", kind.tag())), &text).expect("written");
            let (protocol, suite_name, master_label, tls12) = match &saved {
                SavedSession::Tls13(ticket) => (
                    "TLSv1.3",
                    ticket.suite().name().to_string(),
                    "Resumption PSK",
                    false,
                ),
                SavedSession::Tls12(session) => (
                    "TLSv1.2",
                    session.suite().openssl_name().to_string(),
                    "Master-Key",
                    true,
                ),
            };
            let field = |label: &str| {
                text.lines()
                    .find_map(|line| line.trim().strip_prefix(label))
                    .map(|rest| rest.trim_start_matches([' ', ':']).trim().to_string())
            };
            assert_eq!(field("Protocol").as_deref(), Some(protocol), "{what}");
            assert_eq!(
                field("Cipher").as_deref(),
                Some(suite_name.as_str()),
                "{what}"
            );
            assert!(
                field(master_label).is_some_and(|value| value.len() >= 64),
                "{what}"
            );
            assert_eq!(
                field("Verify return code").as_deref(),
                Some("0 (ok)"),
                "{what}"
            );
            if tls12 {
                assert_eq!(
                    field("Extended master secret").as_deref(),
                    Some("yes"),
                    "{what}"
                );
            } else {
                assert_eq!(field("Max Early Data").as_deref(), Some("16384"), "{what}");
            }

            // `s_client -sess_in` against the same server.
            let (listener, port) = listen();
            let config = Arc::clone(&server_config);
            let server = thread::spawn(move || {
                let mut stream = Stream::accept(config, accept(&listener)).expect("handshake");
                handshake_done();
                let mut early = [0u8; 64];
                let read = stream.connection_mut().read_early_data(&mut early);
                let resumed = stream.connection().is_resumed();
                let status = stream.connection().early_data();
                let mut line = [0u8; 5];
                stream.read_exact(&mut line).expect("ping");
                stream.write_all(b"pong\n").expect("pong");
                stream.close().expect("close_notify");
                (resumed, status, early[..read].to_vec())
            });
            let mut args = kind.oracle_args();
            args.extend(strings(&[
                "-ign_eof",
                "-servername",
                "localhost",
                "-CAfile",
            ]));
            args.push(path_str(&fixtures().join(format!("{IDENTITY}.pem"))).into());
            args.extend(["-sess_in".into(), path_str(&file).into()]);
            if let Kind::Tls13 = kind {
                let early = dir.join("early.txt");
                std::fs::write(&early, EARLY).expect("written");
                args.extend(["-early_data".into(), path_str(&early).into()]);
            }
            let mut client = start_client(oracle, port, &args);
            let feeder = feed(client.stdin.take().expect("stdin"), b"ping\n".to_vec());
            let (resumed, status, early) = server.join().expect("server thread");
            feeder.join().expect("feeder");
            let (stdout, stderr) = client.finish();
            assert!(resumed, "{what}: s_client resumed: {stderr}");
            assert!(stdout.windows(5).any(|w| w == b"pong\n"), "{what}");
            if let Kind::Tls13 = kind {
                assert_eq!(status, EarlyData::Accepted, "{what}");
                assert_eq!(early, EARLY, "{what}: the 0-RTT data");
            }
        }
    }
    completed(&found, KINDS.len(), test);
}

/// `s_client -sess_out` against `s_server` writes a session; oxi-ssl's
/// client reads the file and resumes against the same server with it,
/// sending 0-RTT data in TLS 1.3.
#[test]
fn oxi_ssl_resumes_with_a_session_file_s_client_wrote() {
    let test = "oxi_ssl_resumes_with_a_session_file_s_client_wrote";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        let dir = scratch(oracle, "tls13_session_file_oracle");
        for kind in KINDS {
            let what = format!("{} {}", oracle.version, kind.tag());
            let mut args = kind.oracle_args();
            args.extend(strings(&["-www", "-early_data", "-cert"]));
            args.push(path_str(&fixtures().join(format!("{IDENTITY}.pem"))).into());
            args.push("-key".into());
            args.push(path_str(&fixtures().join(format!("{IDENTITY}.key"))).into());
            let server = start_server_for(oracle, 2, &args);

            let file = dir.join(format!("{}.oracle.pem", kind.tag()));
            let _ = std::fs::remove_file(&file);
            let mut client_args = kind.oracle_args();
            client_args.extend(strings(&[
                "-ign_eof",
                "-servername",
                "localhost",
                "-CAfile",
            ]));
            client_args.push(path_str(&fixtures().join(format!("{IDENTITY}.pem"))).into());
            client_args.extend(["-sess_out".into(), path_str(&file).into()]);
            let mut client = start_client(oracle, server.port, &client_args);
            let feeder = feed(
                client.stdin.take().expect("stdin"),
                b"GET / HTTP/1.0\r\n\r\n".to_vec(),
            );
            feeder.join().expect("feeder");
            let (page, _) = client.finish();
            handshake_done();
            assert!(page.starts_with(b"HTTP/1.0 200 ok"), "{what}: the page");

            let pem = std::fs::read(&file).expect("s_client wrote a session");
            let saved = SavedSession::from_pem(&pem).unwrap_or_else(|err| panic!("{what}: {err}"));
            let session_store = Arc::new(MemorySessionStore::new(8));
            match saved {
                SavedSession::Tls13(ticket) => {
                    assert!(matches!(kind, Kind::Tls13), "{what}");
                    assert_eq!(ticket.max_early_data(), 16_384, "{what}");
                    session_store.put(Some("localhost"), ticket);
                }
                SavedSession::Tls12(session) => {
                    assert!(!matches!(kind, Kind::Tls13), "{what}");
                    session_store.put_tls12(Some("localhost"), session);
                }
            }
            let config = Arc::new(kind.client(&session_store).build().expect("client config"));
            let (resumed, early, page) = fetch(config, server.port, matches!(kind, Kind::Tls13));
            handshake_done();
            let output = server.finish();
            std::fs::write(dir.join(format!("{}.oracle.trace", kind.tag())), &output)
                .expect("written");
            assert!(resumed, "{what}: resumed");
            assert!(page.starts_with(b"HTTP/1.0 200 ok"), "{what}: the page");
            let expected = match kind {
                Kind::Tls13 => EarlyData::Accepted,
                Kind::Tls12Ticket | Kind::Tls12Id => EarlyData::NotOffered,
            };
            assert_eq!(early, expected, "{what}: the request went as 0-RTT data");
        }
    }
    completed(&found, 2 * KINDS.len(), test);
}
