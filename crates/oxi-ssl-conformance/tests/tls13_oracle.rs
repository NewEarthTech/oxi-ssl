//! Differential tests for the TLS 1.3 record layer and key schedule: real
//! sessions between the oracle's own `s_server` and `s_client`.
//!
//! For every oracle, every suite, and the groups X25519MLKEM768, X25519,
//! and P-256, the test starts `openssl s_server -www` on a loopback port
//! with a throwaway key and certificate, connects `openssl s_client`
//! through a relay that records both directions, and has the client log
//! its secrets with `-keylogfile`. The client asks for a key update in each
//! direction before its request, so the session carries handshake,
//! application, post-update, and alert records both ways.
//!
//! From the logged traffic secrets alone, the test opens every record of
//! both directions, follows each KeyUpdate with the next generation this
//! crate derives (and checks it against the one the client logged), checks
//! the Finished messages against the transcript hash of the messages it
//! reassembled, and checks this crate's exporter against the keying
//! material `s_client -keymatexport` printed. One process pair runs at a
//! time, and each process is stopped by its PID when its session ends.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use oxi_ssl::tls::{
    Alert, AlertDescription, CipherSuite, ContentType, Deframer, ExporterSecret,
    HandshakeReassembler, Opener, RecordReader, TrafficSecret, Transcript,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, hex, oracles, to_hex};

/// How long any one step of a session may take.
const TIMEOUT: Duration = Duration::from_secs(30);

const EXPORT_LABEL: &str = "EXPERIMENTAL-oxi-ssl";
const EXPORT_LEN: usize = 32;

/// The request the client sends, after asking for a key update in each
/// direction (`-adv` command mode).
const REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";

/// Each group as `-groups` names it, its code point, and the length of the
/// server's key share: an X25519 public key, an uncompressed P-256 point,
/// or an ML-KEM-768 ciphertext followed by an X25519 public key.
const GROUPS: [(&str, u16, usize); 3] = [
    ("X25519MLKEM768", 0x11ec, 1088 + 32),
    ("X25519", 0x001d, 32),
    ("P-256", 0x0017, 65),
];

/// A process stopped by its PID when dropped, whether its session ended or
/// the test failed.
struct Process {
    child: Child,
    what: String,
}

impl Process {
    /// Waits for the process to exit by itself.
    fn wait(&mut self) {
        let start = Instant::now();
        while start.elapsed() < TIMEOUT {
            if let Ok(Some(status)) = self.child.try_wait() {
                assert!(status.success(), "{} exited with {status}", self.what);
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("{} still running after {TIMEOUT:?}", self.what);
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// Both directions of one session as they crossed the relay, the client's
/// key log, and the keying material it printed.
struct Capture {
    client_to_server: Vec<u8>,
    server_to_client: Vec<u8>,
    keylog: HashMap<String, Vec<Vec<u8>>>,
    exported: Vec<u8>,
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn scratch(oracle: &Oracle) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("tls13_oracle")
        .join(format!("{major}.{minor}.{patch}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// A throwaway P-256 key and self-signed certificate made by the oracle.
fn credentials(oracle: &Oracle, dir: &Path) -> Credentials {
    let key = dir.join("key.pem");
    let cert = dir.join("cert.pem");
    let out = oracle
        .command()
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ])
        .args(["-nodes", "-subj", "/CN=localhost", "-days", "1"])
        .args(["-keyout", path_str(&key), "-out", path_str(&cert)])
        .stdin(Stdio::null())
        .output_in_time()
        .expect("oracle runs");
    assert!(
        out.status.success(),
        "{} req: {}",
        oracle.version,
        String::from_utf8_lossy(&out.stderr)
    );
    Credentials { key, cert }
}

/// Copies `from` to `to` until `from` ends, and returns what it copied.
fn pump(mut from: TcpStream, mut to: TcpStream) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut seen = Vec::new();
        let mut buffer = [0u8; 1 << 14];
        while let Ok(n @ 1..) = from.read(&mut buffer) {
            seen.extend_from_slice(&buffer[..n]);
            if to.write_all(&buffer[..n]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Write);
        seen
    })
}

/// Accepts one connection on `listener` and relays it to `server_port`,
/// returning (client to server, server to client).
fn relay(listener: TcpListener, server_port: u16) -> JoinHandle<(Vec<u8>, Vec<u8>)> {
    thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        let start = Instant::now();
        let client = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(start.elapsed() < TIMEOUT, "no client connected");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("accept: {err}"),
            }
        };
        client.set_nonblocking(false).expect("blocking");
        let server = TcpStream::connect(("127.0.0.1", server_port)).expect("connect to s_server");
        for stream in [&client, &server] {
            stream.set_read_timeout(Some(TIMEOUT)).expect("timeout");
        }
        let upstream = pump(
            client.try_clone().expect("clone"),
            server.try_clone().expect("clone"),
        );
        let downstream = pump(server, client);
        (
            upstream.join().expect("relay thread"),
            downstream.join().expect("relay thread"),
        )
    })
}

/// Starts `s_server` and returns it with its port.
fn start_server(
    oracle: &Oracle,
    suite: CipherSuite,
    group: &str,
    key: &Path,
    cert: &Path,
) -> (Process, u16) {
    let mut child = oracle
        .command()
        .args([
            "s_server",
            "-accept",
            "127.0.0.1:0",
            "-naccept",
            "1",
            "-www",
        ])
        .args(["-tls1_3", "-ciphersuites", suite.name(), "-groups", group])
        .args(["-cipher", security_level(suite)])
        .args(["-key", path_str(key), "-cert", path_str(cert)])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("s_server starts");
    let stdout = child.stdout.take().expect("piped stdout");
    let server = Process {
        child,
        what: format!("{} s_server", oracle.version),
    };
    let mut lines = BufReader::new(stdout).lines();
    let port = loop {
        let line = lines
            .next()
            .expect("s_server prints ACCEPT before it exits")
            .expect("s_server stdout");
        if let Some(address) = line.strip_prefix("ACCEPT ") {
            let port = address.rsplit(':').next().unwrap_or_default();
            break port.parse::<u16>().expect("ACCEPT host:port");
        }
    };
    // Drain the rest of its output so it never blocks on a full pipe.
    thread::spawn(move || lines.for_each(drop));
    (server, port)
}

/// Starts `s_client` through the relay and sends the key update commands
/// and the request, leaving its input open so it reads to the end.
fn start_client(
    oracle: &Oracle,
    suite: CipherSuite,
    group: &str,
    port: u16,
    keylog: &Path,
) -> (Process, ChildStdin, JoinHandle<String>) {
    let mut child = oracle
        .command()
        .args(["s_client", "-connect", &format!("127.0.0.1:{port}"), "-adv"])
        .args(["-tls1_3", "-ciphersuites", suite.name(), "-groups", group])
        .args(["-cipher", security_level(suite)])
        .args(["-keylogfile", path_str(keylog)])
        .args(["-keymatexport", EXPORT_LABEL])
        .args(["-keymatexportlen", &EXPORT_LEN.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("s_client starts");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let output = thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    stdin.write_all(b"{keyup:req}").expect("s_client input");
    stdin.write_all(REQUEST).expect("s_client input");
    let client = Process {
        child,
        what: format!("{} s_client", oracle.version),
    };
    (client, stdin, output)
}

/// NSS key log lines, `LABEL client_random secret`, as label to secrets in
/// file order.
fn parse_keylog(text: &str) -> HashMap<String, Vec<Vec<u8>>> {
    let mut secrets: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [label, _client_random, secret] = fields[..] else {
            panic!("key log line {line:?}");
        };
        let secret = hex(secret).expect("hex secret");
        secrets.entry(label.to_string()).or_default().push(secret);
    }
    secrets
}

/// The paths of the server's key and certificate.
struct Credentials {
    key: PathBuf,
    cert: PathBuf,
}

fn session(
    oracle: &Oracle,
    dir: &Path,
    credentials: &Credentials,
    suite: CipherSuite,
    group: &str,
) -> Capture {
    let keylog = dir.join(format!("{}-{group}.keylog", suite.name()));
    let _ = std::fs::remove_file(&keylog);
    let (mut server, server_port) =
        start_server(oracle, suite, group, &credentials.key, &credentials.cert);
    let listener = TcpListener::bind("127.0.0.1:0").expect("relay listens");
    let relay_port = listener.local_addr().expect("relay address").port();
    let relayed = relay(listener, server_port);
    let (mut client, stdin, output) = start_client(oracle, suite, group, relay_port, &keylog);
    client.wait();
    drop(stdin);
    server.wait();
    let (client_to_server, server_to_client) = relayed.join().expect("relay");
    let output = output.join().expect("s_client output");
    let exported = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Keying material: "))
        .and_then(hex)
        .expect("s_client prints the keying material");
    let keylog = std::fs::read_to_string(&keylog).expect("s_client wrote its key log");
    Capture {
        client_to_server,
        server_to_client,
        keylog: parse_keylog(&keylog),
        exported,
    }
}

/// What one direction carried, opened.
#[derive(Default)]
struct Opened {
    /// Every handshake message, header included.
    messages: Vec<Vec<u8>>,
    application_data: Vec<u8>,
    alerts: Vec<Alert>,
    /// Records of each outer type, before the reader saw them.
    records: HashMap<ContentType, usize>,
    /// Traffic secret generations reached through KeyUpdate.
    updates: Vec<Vec<u8>>,
}

/// Opens one direction from its logged handshake and application traffic
/// secrets. Keys change where the direction's own messages say: after its
/// first message (ClientHello or ServerHello), after its Finished, and
/// after each KeyUpdate, which moves to the next generation of the
/// application secret as this crate derives it.
fn open_direction(
    bytes: &[u8],
    suite: CipherSuite,
    handshake: &[u8],
    application: &[u8],
) -> Opened {
    let mut opened = Opened::default();
    let mut deframer = Deframer::new();
    deframer.push(bytes);
    while let Some(record) = deframer.next_record().expect("valid records") {
        *opened.records.entry(record.content_type).or_default() += 1;
    }
    deframer.finish().expect("no partial record");

    let keys = |secret: &TrafficSecret| Opener::new(secret.traffic_keys().expect("keys"));
    let handshake = TrafficSecret::from_bytes(suite, handshake).expect("hash length");
    let mut application = TrafficSecret::from_bytes(suite, application).expect("hash length");
    let mut reader = RecordReader::new();
    reader.allow_change_cipher_spec(true);
    reader.push(bytes);
    let mut reassembler = HandshakeReassembler::new(1 << 16);
    while let Some((content_type, content)) = reader
        .next_plaintext()
        .expect("the record opens")
        .map(|plaintext| (plaintext.content_type, plaintext.content.to_vec()))
    {
        match content_type {
            ContentType::Handshake => reassembler.push(&content),
            ContentType::ApplicationData => {
                reassembler.check_boundary().expect("not inside a message");
                opened.application_data.extend_from_slice(&content);
                continue;
            }
            ContentType::Alert => {
                reassembler.check_boundary().expect("not inside a message");
                opened
                    .alerts
                    .push(Alert::parse(&content).expect("one alert"));
                continue;
            }
            other => panic!("{other:?} came out of the reader"),
        }
        let mut messages = Vec::new();
        while let Some(message) = reassembler.next_message().expect("valid message") {
            messages.push(message.encoded.to_vec());
        }
        for message in messages {
            match message[0] {
                1 | 2 => reader.set_opener(keys(&handshake)),
                20 => {
                    reassembler
                        .check_boundary()
                        .expect("Finished ends its record");
                    reader.allow_change_cipher_spec(false);
                    reader.set_opener(keys(&application));
                }
                24 => {
                    reassembler
                        .check_boundary()
                        .expect("KeyUpdate ends its record");
                    application.update().expect("next generation");
                    opened.updates.push(application.as_bytes().to_vec());
                    reader.set_opener(keys(&application));
                }
                _ => {}
            }
            opened.messages.push(message);
        }
    }
    reader.finish().expect("no partial record");
    opened
}

/// The ServerHello's cipher suite and key share (group, length).
fn server_hello_choice(server_hello: &[u8]) -> (u16, u16, usize) {
    let body = &server_hello[4..];
    let at = 35 + usize::from(body[34]);
    let suite = u16::from_be_bytes([body[at], body[at + 1]]);
    let mut extensions = &body[at + 5..];
    while let [t0, t1, l0, l1, rest @ ..] = extensions {
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let (data, next) = rest.split_at(len);
        if [*t0, *t1] == [0x00, 0x33] {
            let group = u16::from_be_bytes([data[0], data[1]]);
            let share_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
            return (suite, group, share_len);
        }
        extensions = next;
    }
    panic!("ServerHello without key_share");
}

/// Secret `label` from the key log, the `index`th time it appears.
fn logged<'a>(capture: &'a Capture, label: &str, index: usize) -> &'a [u8] {
    capture
        .keylog
        .get(label)
        .and_then(|secrets| secrets.get(index))
        .unwrap_or_else(|| panic!("no {label} #{index} in the key log"))
}

/// Checks one session and returns how many records it opened.
fn check(capture: &Capture, suite: CipherSuite, group: u16, share_len: usize) -> usize {
    let client = open_direction(
        &capture.client_to_server,
        suite,
        logged(capture, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", 0),
        logged(capture, "CLIENT_TRAFFIC_SECRET_0", 0),
    );
    let server = open_direction(
        &capture.server_to_client,
        suite,
        logged(capture, "SERVER_HANDSHAKE_TRAFFIC_SECRET", 0),
        logged(capture, "SERVER_TRAFFIC_SECRET_0", 0),
    );

    let client_types: Vec<u8> = client.messages.iter().map(|m| m[0]).collect();
    let server_types: Vec<u8> = server.messages.iter().map(|m| m[0]).collect();
    assert_eq!(
        client_types,
        [1, 20, 24],
        "ClientHello, Finished, KeyUpdate"
    );
    assert_eq!(server_types[..5], [2, 8, 11, 15, 20], "the server's flight");
    assert_eq!(server_types.last(), Some(&24), "the server's KeyUpdate");
    assert!(
        server_types[5..].iter().all(|&t| t == 4 || t == 24),
        "tickets"
    );

    let (negotiated, key_share, len) = server_hello_choice(&server.messages[0]);
    assert_eq!(negotiated, suite.code(), "negotiated suite");
    assert_eq!((key_share, len), (group, share_len), "negotiated group");

    // The Finished messages, against the transcript of the messages opened.
    let mut transcript = Transcript::new();
    transcript.add(&client.messages[0]);
    transcript.select(suite).expect("one hash");
    for message in &server.messages[..4] {
        transcript.add(message);
    }
    for (side, finished, secret) in [
        (
            "server",
            &server.messages[4],
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        ),
        (
            "client",
            &client.messages[1],
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        ),
    ] {
        TrafficSecret::from_bytes(suite, logged(capture, secret, 0))
            .expect("hash length")
            .finished_key()
            .expect("finished key")
            .verify(&transcript.hash().expect("selected"), &finished[4..])
            .unwrap_or_else(|err| panic!("{side} Finished: {err}"));
        transcript.add(finished);
    }

    // Each KeyUpdate moved to the generation the client logged.
    assert_eq!(client.updates.len(), 1);
    assert_eq!(server.updates.len(), 1);
    assert_eq!(
        to_hex(&client.updates[0]),
        to_hex(logged(capture, "CLIENT_TRAFFIC_SECRET_N", 0))
    );
    assert_eq!(
        to_hex(&server.updates[0]),
        to_hex(logged(capture, "SERVER_TRAFFIC_SECRET_N", 0))
    );

    let exporter =
        ExporterSecret::from_bytes(suite, logged(capture, "EXPORTER_SECRET", 0)).expect("length");
    let mut exported = [0u8; EXPORT_LEN];
    exporter
        .export(EXPORT_LABEL.as_bytes(), b"", &mut exported)
        .expect("exports");
    assert_eq!(to_hex(&exported), to_hex(&capture.exported), "exporter");

    assert_eq!(client.application_data, REQUEST);
    assert!(
        server.application_data.starts_with(b"HTTP/1.0 200 ok\r\n"),
        "the server's response"
    );
    let close_notify = |opened: &Opened| {
        opened
            .alerts
            .iter()
            .any(|alert| alert.description == AlertDescription::CloseNotify)
    };
    assert!(close_notify(&server), "the server's close_notify");

    for opened in [&client, &server] {
        assert_eq!(
            opened.records.get(&ContentType::ChangeCipherSpec),
            Some(&1),
            "one compatibility change_cipher_spec each way"
        );
    }
    [&client, &server]
        .iter()
        .flat_map(|opened| opened.records.values())
        .sum()
}

/// The oracle's `-cipher` list for `suite`: security level 0 for
/// TLS_AES_128_CCM_8_SHA256, whose 64-bit tag OpenSSL takes at no higher
/// level (openssl-ciphers(1)).
fn security_level(suite: CipherSuite) -> &'static str {
    match suite {
        CipherSuite::Aes128Ccm8Sha256 => "DEFAULT:@SECLEVEL=0",
        _ => "DEFAULT",
    }
}

#[test]
fn oracle_sessions_open_with_the_logged_secrets() {
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP tls13_oracle: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    for oracle in &found {
        let dir = scratch(oracle);
        let credentials = credentials(oracle, &dir);
        for &suite in CipherSuite::ALL {
            for (group, code, share_len) in GROUPS {
                let capture = session(oracle, &dir, &credentials, suite, group);
                let records = check(&capture, suite, code, share_len);
                eprintln!(
                    "{}: {} {group}: {records} records opened, {} and {} bytes",
                    oracle.version,
                    suite.name(),
                    capture.client_to_server.len(),
                    capture.server_to_client.len()
                );
            }
        }
    }
}
