//! TLS 1.3 part 3 against every oracle, in both roles: resumption with
//! the oracle's default tickets under every hybrid group and each suite,
//! 0-RTT data taken and refused, post-handshake client authentication,
//! certificate choice by server name, and `record_size_limit`. Each
//! session compares oxi-ssl's key log with the oracle's, the early and
//! resumed secrets included.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use oxi_ssl::rand::SystemRng;
use oxi_ssl::tls::{
    CipherSuite, ClientAuth, ClientConfig, ClientConfigBuilder, Connection, EarlyData,
    MemorySessionStore, NamedGroup, PathVerifier, ServerConfig, SignatureScheme, Stream, TicketKey,
    UnixTime,
};
use oxi_ssl_conformance::Oracle;

use super::schemes::{self_certified, self_client_verifier, self_verifier};
use super::support::{
    Lines, accept, certificates, connect, feed, fixtures, listen, now, oracle_keylog, path_str,
    private_key, same_keylog, scratch, start_client, start_server_for, store,
};
use super::{
    MATRIX_SCHEME, REQUEST, client_config, completed, found_oracles, handshake_done, ping_pong,
    security_level, server_config, server_identity, strings, verifying,
};

/// The hybrid groups of RFC 10024.
const HYBRIDS: [NamedGroup; 3] = [
    NamedGroup::X25519MlKem768,
    NamedGroup::SecP256r1MlKem768,
    NamedGroup::SecP384r1MlKem1024,
];

fn session_store() -> Arc<MemorySessionStore> {
    Arc::new(MemorySessionStore::new(16))
}

fn keylog_args(path: &Path) -> Vec<String> {
    let _ = std::fs::remove_file(path);
    vec!["-keylogfile".into(), path_str(path).into()]
}

/// Checks the key logs of a client and a server over sessions of which one
/// offered 0-RTT data that the server refused: the server never derives the
/// early secrets of that one, so the client's log holds two lines more,
/// its `CLIENT_EARLY_TRAFFIC_SECRET` and `EARLY_EXPORTER_SECRET`, and the
/// logs agree on every other line.
fn same_keylog_but_refused_early(client: &[String], server: &[String], what: &str) {
    let extra: Vec<&String> = client
        .iter()
        .filter(|line| !server.contains(line))
        .collect();
    assert_eq!(extra.len(), 2, "{what}: {extra:?}");
    let random = |line: &str| line.split(' ').nth(1).map(String::from);
    assert_eq!(random(extra[0]), random(extra[1]), "{what}: one session's");
    for line in &extra {
        assert!(
            line.starts_with("CLIENT_EARLY_TRAFFIC_SECRET ")
                || line.starts_with("EARLY_EXPORTER_SECRET "),
            "{what}: {line}"
        );
    }
    let kept: Vec<String> = client
        .iter()
        .filter(|line| server.contains(line))
        .cloned()
        .collect();
    same_keylog(&kept, server, what);
}

/// Asks a `-www` server for its page, reads it to the server's
/// close_notify, and closes.
fn page(stream: &mut Stream<TcpStream>) {
    stream.write_all(REQUEST).expect("request");
    let mut page = Vec::new();
    stream.read_to_end(&mut page).expect("page");
    assert!(page.starts_with(b"HTTP/1.0 200 ok\r\n"), "the page");
    stream.close().expect("close_notify");
}

/// Hands `connection` what `tcp` brings and sends what it writes, until
/// `done` holds; the peer closing first is an error.
fn drive(
    connection: &mut Connection,
    tcp: &mut TcpStream,
    clock: UnixTime,
    mut done: impl FnMut(&Connection) -> bool,
) {
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let output = connection.take_output();
        if !output.is_empty() {
            tcp.write_all(&output).expect("sends");
        }
        if done(connection) {
            return;
        }
        let read = tcp.read(&mut buf).expect("reads");
        assert!(read > 0, "the peer closed: {:?}", connection.error());
        connection
            .receive(&buf[..read], clock)
            .unwrap_or_else(|error| panic!("receive: {error}"));
    }
}

/// Sends close_notify and reads until the peer's, or the end of the
/// stream.
fn close(connection: &mut Connection, tcp: &mut TcpStream) {
    connection.close().expect("close_notify");
    tcp.write_all(&connection.take_output()).expect("sends");
    let mut buf = vec![0u8; 1 << 16];
    while !connection.peer_closed() {
        match tcp.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if connection.receive(&buf[..read], now()).is_err() {
                    break;
                }
            }
        }
    }
}

/// A client connection over TCP to `port`, with the clock at `clock`.
fn client(config: ClientConfigBuilder, port: u16, clock: UnixTime) -> (Connection, TcpStream) {
    let config = Arc::new(config.build().expect("client config"));
    let connection = Connection::client(config, Box::new(SystemRng), clock).expect("starts");
    (connection, connect(port))
}

#[test]
fn resumption_with_default_tickets_both_roles() {
    let (found, _one_at_a_time) = found_oracles("resumption_with_default_tickets_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        for group in HYBRIDS {
            for &suite in CipherSuite::ALL {
                let tag = format!("resume-{}-{}", group.name(), suite.name());
                resume_as_client(oracle, &dir, &tag, group, suite);
                resume_as_server(oracle, &dir, &tag, group, suite);
            }
        }
        eprintln!(
            "{}: {} resumptions in each role",
            oracle.version,
            HYBRIDS.len() * CipherSuite::ALL.len()
        );
    }
    completed(
        &found,
        4 * HYBRIDS.len() * CipherSuite::ALL.len(),
        "resumption_with_default_tickets_both_roles",
    );
}

/// oxi-ssl's client against `s_server -www`, which sends two tickets after
/// a full handshake: the second connection resumes with one of them.
fn resume_as_client(oracle: &Oracle, dir: &Path, tag: &str, group: NamedGroup, suite: CipherSuite) {
    let keylog = dir.join(format!("{tag}.client.keylog"));
    let mut args = strings(&["-tls1_3", "-www", "-groups", group.name()]);
    args.extend(["-ciphersuites".into(), suite.name().into()]);
    args.extend(security_level(suite));
    args.extend(server_identity(MATRIX_SCHEME));
    args.extend(keylog_args(&keylog));
    let server = start_server_for(oracle, 2, &args);
    let store = session_store();
    let lines = Arc::new(Lines::default());
    let config = Arc::new(
        client_config(self_verifier(MATRIX_SCHEME))
            .cipher_suites(&[suite])
            .groups(&[group])
            .key_shares(&[group])
            .session_store(store.clone())
            .key_log(lines.clone())
            .build()
            .expect("client config"),
    );
    let what = format!("{} {tag}", oracle.version);
    for resumed in [false, true] {
        let mut stream = Stream::connect(Arc::clone(&config), connect(server.port))
            .unwrap_or_else(|err| panic!("{what}: {err}"));
        handshake_done();
        assert_eq!(stream.connection().is_resumed(), resumed, "{what}");
        assert_eq!(stream.connection().group(), Some(group), "{what}");
        assert_eq!(stream.connection().cipher_suite(), Some(suite), "{what}");
        page(&mut stream);
    }
    let output = server.finish();
    std::fs::write(dir.join(format!("{tag}.trace")), &output).expect("trace written");
    assert_eq!(
        output.matches("NewSessionTicket").count(),
        3,
        "{what}: 2 + 1 tickets"
    );
    assert_eq!(
        same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what),
        10
    );
}

/// `s_client -sess_out`, then `s_client -sess_in`, against oxi-ssl's
/// server.
fn resume_as_server(oracle: &Oracle, dir: &Path, tag: &str, group: NamedGroup, suite: CipherSuite) {
    let lines = Arc::new(Lines::default());
    let config = Arc::new(
        server_config(self_certified(MATRIX_SCHEME))
            .cipher_suites(&[suite])
            .groups(&[group])
            .key_log(lines.clone())
            .build()
            .expect("server config"),
    );
    let session = dir.join(format!("{tag}.session.pem"));
    let _ = std::fs::remove_file(&session);
    let mut oracle_lines = Vec::new();
    let what = format!("{} {tag} as server", oracle.version);
    for resumed in [false, true] {
        let (listener, port) = listen();
        let server_config = Arc::clone(&config);
        let server = thread::spawn(move || {
            let mut stream = Stream::accept(server_config, accept(&listener)).expect("handshake");
            handshake_done();
            let resumed = stream.connection().is_resumed();
            let group = stream.connection().group();
            ping_pong(&mut stream);
            (resumed, group)
        });
        let keylog = dir.join(format!("{tag}.{resumed}.server.keylog"));
        let mut args = verifying(&format!("self/{}.pem", MATRIX_SCHEME.name()));
        args.extend(strings(&[
            "-groups",
            group.name(),
            "-ciphersuites",
            suite.name(),
        ]));
        args.extend(security_level(suite));
        args.extend(keylog_args(&keylog));
        let flag = if resumed { "-sess_in" } else { "-sess_out" };
        args.extend([flag.into(), path_str(&session).into()]);
        let mut client = start_client(oracle, port, &args);
        let feeder = feed(client.stdin.take().expect("stdin"), b"ping\n".to_vec());
        let (was_resumed, negotiated) = server.join().expect("server thread");
        feeder.join().expect("feeder");
        let (stdout, _) = client.finish();
        assert!(stdout.windows(5).any(|w| w == b"pong\n"), "{what}");
        assert_eq!(was_resumed, resumed, "{what}");
        assert_eq!(negotiated, Some(group), "{what}");
        oracle_lines.extend(oracle_keylog(&keylog));
    }
    assert_eq!(same_keylog(&lines.lines(), &oracle_lines, &what), 10);
}

#[test]
fn zero_rtt_taken_and_refused_both_roles() {
    let (found, _one_at_a_time) = found_oracles("zero_rtt_taken_and_refused_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        zero_rtt_as_client(oracle, &dir);
        zero_rtt_as_server(oracle, &dir);
    }
    completed(&found, 6, "zero_rtt_taken_and_refused_both_roles");
}

/// oxi-ssl's client against `s_server -early_data`: a full handshake for
/// its tickets, a resumption whose 0-RTT data the oracle takes, and one
/// whose ticket age is 30 seconds off, which the oracle resumes but
/// whose 0-RTT data it refuses.
fn zero_rtt_as_client(oracle: &Oracle, dir: &Path) {
    let keylog = dir.join("zero-rtt.client.keylog");
    let mut args = strings(&["-tls1_3", "-early_data"]);
    args.extend(server_identity(MATRIX_SCHEME));
    args.extend(keylog_args(&keylog));
    let server = start_server_for(oracle, 3, &args);
    let store = session_store();
    let lines = Arc::new(Lines::default());
    let config = || {
        client_config(self_verifier(MATRIX_SCHEME))
            .session_store(store.clone())
            .early_data(true)
            .key_log(lines.clone())
    };
    let what = format!("{} 0-RTT as client", oracle.version);

    let (mut connection, mut tcp) = client(config(), server.port, now());
    drive(&mut connection, &mut tcp, now(), |_| store.len() >= 2);
    handshake_done();
    assert_eq!(connection.early_data(), EarlyData::NotOffered);
    close(&mut connection, &mut tcp);

    for (skew, expected) in [(0, EarlyData::Accepted), (30, EarlyData::Rejected)] {
        let clock = UnixTime(now().0 + skew);
        let (mut connection, mut tcp) = client(config(), server.port, clock);
        assert_eq!(connection.early_data(), EarlyData::Offered, "{what}");
        let data: &[u8] = if skew == 0 {
            b"taken early\n"
        } else {
            b"refused early\n"
        };
        assert_eq!(connection.send_early_data(data), Ok(data.len()));
        drive(&mut connection, &mut tcp, clock, Connection::is_connected);
        handshake_done();
        assert!(connection.is_resumed(), "{what}");
        assert_eq!(connection.early_data(), expected, "{what} {skew} s");
        connection.send(b"after\n").expect("sends");
        close(&mut connection, &mut tcp);
    }
    let output = server.finish();
    std::fs::write(dir.join("zero-rtt.client.trace"), &output).expect("trace written");
    assert!(
        output.contains("taken early"),
        "{what}: the oracle printed the 0-RTT data"
    );
    assert!(!output.contains("refused early"), "{what}");
    let ours = lines.lines();
    let theirs = oracle_keylog(&keylog);
    assert!(
        theirs
            .iter()
            .any(|line| line.starts_with("CLIENT_EARLY_TRAFFIC_SECRET ")),
        "{what}: the oracle logged the taken session's early secrets"
    );
    same_keylog_but_refused_early(&ours, &theirs, &what);
}

/// `s_client -early_data` against oxi-ssl's server: a full handshake, a
/// resumption whose 0-RTT data the server takes, and one under a server
/// that takes none.
fn zero_rtt_as_server(oracle: &Oracle, dir: &Path) {
    let lines = Arc::new(Lines::default());
    let build = |max: u32| {
        Arc::new(
            server_config(self_certified(MATRIX_SCHEME))
                .ticket_key(TicketKey::new([3; 16], &[7; 32]))
                .max_early_data(max)
                .key_log(lines.clone())
                .build()
                .expect("server config"),
        )
    };
    let takes = build(16_384);
    let refuses = build(0);
    let early = dir.join("zero-rtt.early.txt");
    std::fs::write(&early, b"early from s_client\n").expect("written");
    let sessions = [dir.join("zero-rtt.1.pem"), dir.join("zero-rtt.2.pem")];
    let what = format!("{} 0-RTT as server", oracle.version);
    let mut oracle_lines = Vec::new();
    let runs = [
        (
            Arc::clone(&takes),
            None,
            Some(&sessions[0]),
            EarlyData::NotOffered,
        ),
        (
            takes,
            Some(&sessions[0]),
            Some(&sessions[1]),
            EarlyData::Accepted,
        ),
        (refuses, Some(&sessions[1]), None, EarlyData::Rejected),
    ];
    for (index, (config, session_in, session_out, expected)) in runs.into_iter().enumerate() {
        let (listener, port) = listen();
        let server = thread::spawn(move || {
            let mut stream = Stream::accept(config, accept(&listener)).expect("handshake");
            handshake_done();
            let mut buf = [0u8; 64];
            let read = stream.connection_mut().read_early_data(&mut buf);
            let status = stream.connection().early_data();
            ping_pong(&mut stream);
            (status, buf[..read].to_vec())
        });
        let keylog = dir.join(format!("zero-rtt.{index}.server.keylog"));
        let mut args = verifying(&format!("self/{}.pem", MATRIX_SCHEME.name()));
        args.extend(keylog_args(&keylog));
        if let Some(session) = session_in {
            args.extend(["-sess_in".into(), path_str(session).into()]);
            args.extend(["-early_data".into(), path_str(&early).into()]);
        }
        if let Some(session) = session_out {
            let _ = std::fs::remove_file(session);
            args.extend(["-sess_out".into(), path_str(session).into()]);
        }
        let mut client = start_client(oracle, port, &args);
        let feeder = feed(client.stdin.take().expect("stdin"), b"ping\n".to_vec());
        let (status, data) = server.join().expect("server thread");
        feeder.join().expect("feeder");
        let (_, stderr) = client.finish();
        std::fs::write(dir.join(format!("zero-rtt.{index}.brief")), &stderr).expect("written");
        assert_eq!(status, expected, "{what} {index}");
        let taken = expected == EarlyData::Accepted;
        assert_eq!(data == b"early from s_client\n", taken, "{what} {index}");
        oracle_lines.extend(oracle_keylog(&keylog));
    }
    same_keylog_but_refused_early(&oracle_lines, &lines.lines(), &what);
}

#[test]
fn post_handshake_authentication_both_roles() {
    let (found, _one_at_a_time) = found_oracles("post_handshake_authentication_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        pha_as_server(oracle, &dir);
        pha_as_client(oracle, &dir);
    }
    completed(&found, 2, "post_handshake_authentication_both_roles");
}

/// `s_client -enable_pha` against oxi-ssl's server, which asks for a
/// certificate after the handshake and checks it with `PathVerifier`.
fn pha_as_server(oracle: &Oracle, dir: &Path) {
    let client_scheme = SignatureScheme::MlDsa44;
    let lines = Arc::new(Lines::default());
    let config = Arc::new(
        server_config(self_certified(MATRIX_SCHEME))
            .post_handshake_auth(ClientAuth::Required(self_client_verifier(client_scheme)))
            .key_log(lines.clone())
            .build()
            .expect("server config"),
    );
    let (listener, port) = listen();
    let server = thread::spawn(move || {
        let mut tcp = accept(&listener);
        let mut connection = Connection::server(config, Box::new(SystemRng));
        drive(&mut connection, &mut tcp, now(), Connection::is_connected);
        handshake_done();
        drive(&mut connection, &mut tcp, now(), |c| c.readable() >= 5);
        assert!(connection.peer_certificates().is_empty());
        connection.request_client_certificate().expect("asks");
        drive(&mut connection, &mut tcp, now(), |c| {
            !c.peer_certificates().is_empty()
        });
        let scheme = connection.peer_signature_scheme();
        connection.send(b"pong\n").expect("pong");
        close(&mut connection, &mut tcp);
        scheme
    });
    let keylog = dir.join("pha.server.keylog");
    let mut args = verifying(&format!("self/{}.pem", MATRIX_SCHEME.name()));
    let name = client_scheme.name();
    args.extend([
        "-enable_pha".into(),
        "-cert".into(),
        path_str(&fixtures().join(format!("self/{name}.pem"))).into(),
        "-key".into(),
        path_str(&fixtures().join(format!("self/{name}.key"))).into(),
    ]);
    args.extend(keylog_args(&keylog));
    let mut client = start_client(oracle, port, &args);
    let feeder = feed(client.stdin.take().expect("stdin"), b"ping\n".to_vec());
    let scheme = server.join().expect("server thread");
    feeder.join().expect("feeder");
    let (stdout, _) = client.finish();
    assert!(stdout.windows(5).any(|w| w == b"pong\n"));
    let what = format!("{} post-handshake auth as server", oracle.version);
    assert_eq!(scheme, Some(client_scheme), "{what}");
    same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what);
}

/// oxi-ssl's client against `s_server -verify 1`, which asks for a
/// certificate in the handshake and again after it when its input reads
/// `c`, then sends two new tickets, as SSL_verify_client_post_handshake(3)
/// says.
fn pha_as_client(oracle: &Oracle, dir: &Path) {
    let keylog = dir.join("pha.client.keylog");
    let client_scheme = SignatureScheme::MlDsa44;
    let name = client_scheme.name();
    let mut args = strings(&["-tls1_3", "-verify", "1", "-verify_return_error"]);
    args.extend([
        "-verifyCAfile".into(),
        path_str(&fixtures().join(format!("self/{name}.pem"))).into(),
    ]);
    args.extend(server_identity(MATRIX_SCHEME));
    args.extend(keylog_args(&keylog));
    let mut server = start_server_for(oracle, 1, &args);
    let store = session_store();
    let lines = Arc::new(Lines::default());
    let config = client_config(self_verifier(MATRIX_SCHEME))
        .post_handshake_auth(true)
        .client_certificate(self_certified(client_scheme))
        .session_store(store.clone())
        .key_log(lines.clone());
    let (mut connection, mut tcp) = client(config, server.port, now());
    drive(&mut connection, &mut tcp, now(), |_| store.len() >= 2);
    handshake_done();
    let mut stdin = server.stdin.take().expect("stdin");
    stdin.write_all(b"c\n").expect("asks s_server");
    stdin.flush().expect("flushes");
    drive(&mut connection, &mut tcp, now(), |_| store.len() >= 4);
    close(&mut connection, &mut tcp);
    drop(stdin);
    let output = server.finish();
    std::fs::write(dir.join("pha.client.trace"), &output).expect("trace written");
    let what = format!("{} post-handshake auth as client", oracle.version);
    assert_eq!(
        output
            .matches("Signature Algorithm: mldsa44 (0x0904)")
            .count(),
        2,
        "{what}: the client's CertificateVerify in and after the handshake"
    );
    same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what);
}

#[test]
fn certificate_choice_by_server_name_both_roles() {
    let (found, _one_at_a_time) = found_oracles("certificate_choice_by_server_name_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        sni_as_client(oracle, &dir);
        sni_as_server(oracle, &dir);
    }
    completed(&found, 4, "certificate_choice_by_server_name_both_roles");
}

/// oxi-ssl's client against `s_server -servername wrong.example -cert2`:
/// that name gets the second certificate, any other the first.
fn sni_as_client(oracle: &Oracle, dir: &Path) {
    let keylog = dir.join("sni.client.keylog");
    let mut args = strings(&["-tls1_3", "-www", "-servername", "wrong.example"]);
    args.extend(server_identity(MATRIX_SCHEME));
    args.extend([
        "-cert2".into(),
        path_str(&fixtures().join("bad/wrong-host.pem")).into(),
        "-key2".into(),
        path_str(&fixtures().join("bad/wrong-host.key")).into(),
    ]);
    args.extend(keylog_args(&keylog));
    let server = start_server_for(oracle, 2, &args);
    let lines = Arc::new(Lines::default());
    let what = format!("{} SNI as client", oracle.version);
    let root: Arc<dyn oxi_ssl::tls::CertificateVerifier> =
        Arc::new(PathVerifier::for_servers(store("chain/root.pem")));
    let runs = [
        ("wrong.example", "bad/wrong-host.pem", root),
        (
            "localhost",
            "self/mldsa65.pem",
            self_verifier(MATRIX_SCHEME),
        ),
    ];
    for (name, expected, verifier) in runs {
        let config = Arc::new(
            ClientConfig::builder(verifier)
                .server_name(name)
                .key_log(lines.clone())
                .build()
                .expect("client config"),
        );
        let mut stream = Stream::connect(config, connect(server.port))
            .unwrap_or_else(|err| panic!("{what} {name}: {err}"));
        handshake_done();
        assert_eq!(
            stream.connection().peer_certificates()[0].to_der(),
            certificates(expected)[0].to_der(),
            "{what} {name}"
        );
        page(&mut stream);
    }
    let output = server.finish();
    std::fs::write(dir.join("sni.client.trace"), &output).expect("trace written");
    // 3.5.10 writes no key log for a connection its second context takes
    // (docs/research/tls13-oracle.md).
    if oracle.release.0 >= 4 {
        same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what);
    }
}

/// `s_client -servername` against oxi-ssl's server holding a default
/// certificate and one for `wrong.example`, and against one with no
/// default, which refuses another name with `unrecognized_name`.
fn sni_as_server(oracle: &Oracle, dir: &Path) {
    let wrong_host = || {
        oxi_ssl::tls::CertifiedKey::new(
            certificates("bad/wrong-host.pem"),
            private_key("bad/wrong-host.key"),
        )
        .expect("certified")
    };
    let what = format!("{} SNI as server", oracle.version);
    let runs: [(&str, &str, bool); 3] = [
        ("wrong.example", "chain/root.pem", true),
        ("localhost", "self/mldsa65.pem", true),
        ("other.example", "chain/root.pem", false),
    ];
    for (name, anchor, with_default) in runs {
        let lines = Arc::new(Lines::default());
        let defaults = if with_default {
            vec![self_certified(MATRIX_SCHEME)]
        } else {
            Vec::new()
        };
        let config = Arc::new(
            ServerConfig::builder(defaults)
                .certificates_for_name("wrong.example", vec![wrong_host()])
                .key_log(lines.clone())
                .build()
                .expect("server config"),
        );
        let (listener, port) = listen();
        let server = thread::spawn(move || {
            Stream::accept(config, accept(&listener)).map(|mut stream| {
                handshake_done();
                ping_pong(&mut stream);
            })
        });
        let keylog = dir.join(format!("sni.{name}.server.keylog"));
        let mut args = verifying(anchor);
        args.extend(strings(&["-servername", name, "-verify_hostname", name]));
        args.extend(keylog_args(&keylog));
        let mut client = start_client(oracle, port, &args);
        let feeder = feed(client.stdin.take().expect("stdin"), b"ping\n".to_vec());
        let served = server.join().expect("server thread");
        feeder.join().expect("feeder");
        let (_, stderr) = client.finish();
        std::fs::write(dir.join(format!("sni.{name}.brief")), &stderr).expect("written");
        if with_default {
            assert!(served.is_ok(), "{what} {name}: {served:?}");
            assert!(
                stderr.contains("Verification: OK"),
                "{what} {name}: {stderr}"
            );
            same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what);
        } else {
            let error = served.expect_err("refused");
            assert!(error.to_string().contains("server name"), "{what}: {error}");
            assert!(stderr.contains("unrecognized name"), "{what}: {stderr}");
        }
    }
}

#[test]
fn record_size_limit_both_roles() {
    let (found, _one_at_a_time) = found_oracles("record_size_limit_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let keylog = dir.join("rsl.client.keylog");
        let mut args = strings(&["-tls1_3", "-www"]);
        args.extend(server_identity(MATRIX_SCHEME));
        args.extend(keylog_args(&keylog));
        let server = start_server_for(oracle, 1, &args);
        let lines = Arc::new(Lines::default());
        let config = Arc::new(
            client_config(self_verifier(MATRIX_SCHEME))
                .record_size_limit(512)
                .key_log(lines.clone())
                .build()
                .expect("client config"),
        );
        let mut stream = Stream::connect(config, connect(server.port)).expect("handshake");
        handshake_done();
        page(&mut stream);
        let output = server.finish();
        std::fs::write(dir.join("rsl.client.trace"), &output).expect("trace written");
        let what = format!("{} record_size_limit as client", oracle.version);
        same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what);

        let lines = Arc::new(Lines::default());
        let config = Arc::new(
            server_config(self_certified(MATRIX_SCHEME))
                .record_size_limit(256)
                .key_log(lines.clone())
                .build()
                .expect("server config"),
        );
        let (listener, port) = listen();
        let server = thread::spawn(move || {
            let mut stream = Stream::accept(config, accept(&listener)).expect("handshake");
            handshake_done();
            ping_pong(&mut stream);
        });
        let keylog = dir.join("rsl.server.keylog");
        let mut args = verifying(&format!("self/{}.pem", MATRIX_SCHEME.name()));
        args.extend(keylog_args(&keylog));
        let mut client = start_client(oracle, port, &args);
        let feeder = feed(client.stdin.take().expect("stdin"), b"ping\n".to_vec());
        server.join().expect("server thread");
        feeder.join().expect("feeder");
        client.finish();
        let what = format!("{} record_size_limit as server", oracle.version);
        same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what);
    }
    completed(&found, 2, "record_size_limit_both_roles");
}
