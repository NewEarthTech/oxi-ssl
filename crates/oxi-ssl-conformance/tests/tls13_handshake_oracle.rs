//! TLS 1.3 handshakes between oxi-ssl and every oracle, in both roles:
//! oxi-ssl's client against `openssl s_server`, and `openssl s_client`
//! against oxi-ssl's server.
//!
//! Every in-scope group with each cipher suite, every in-scope signature
//! scheme, a three-level ML-DSA chain, HelloRetryRequest both ways (a
//! missing share and a cookie), client authentication, ALPN, SNI,
//! KeyUpdate, close_notify, and a mebibyte of application data each way.
//! Each session checks the suite, group, and scheme from the oracle's own
//! output (`s_server -trace`, `s_client -brief`), and compares oxi-ssl's
//! key log with the oracle's `-keylogfile`, line for line once both are
//! sorted. The certificates are the fixtures of `scripts/tls-fixtures.sh`.
//!
//! Last, oxi-ssl's server sends `s_client` a broken Finished and a broken
//! CertificateVerify, and the test records the alert each oracle answers
//! with. The `sessions` module adds resumption, 0-RTT data,
//! post-handshake authentication, certificate choice by server name, and
//! `record_size_limit`.
//!
//! One oracle process runs at a time, on a loopback port, and is stopped
//! by its PID when its session ends. Each test skips, saying so, when no
//! oracle is present, and asserts how many handshakes it completed.

#![forbid(unsafe_code)]

#[path = "tls13_handshake_oracle/psk.rs"]
mod psk;
#[path = "tls13_handshake_oracle/schemes.rs"]
mod schemes;
#[path = "tls13_handshake_oracle/session_files.rs"]
mod session_files;
#[path = "tls13_handshake_oracle/sessions.rs"]
mod sessions;
#[path = "tls13_handshake_oracle/support.rs"]
mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use oxi_ssl::tls::{
    AlertDescription, CertificateVerifier, CertifiedKey, CipherSuite, ClientAuth, ClientConfig,
    ClientConfigBuilder, Connection, ContentType, Deframer, HandshakeReassembler, NamedGroup,
    Opener, PathVerifier, Sealer, ServerConfig, ServerConfigBuilder, SignatureScheme, Stream,
    TrafficSecret,
};
use oxi_ssl_conformance::{Oracle, hex, oracles};

use schemes::{
    brief_group, chain_certified, fixture_name, oracle_has_scheme, self_certified,
    self_client_verifier, self_verifier, traced,
};
use support::{
    Lines, Receiver, Server, accept, brief, certificates, connect, feed, fixtures, listen, now,
    oracle_keylog, path_str, same_keylog, scratch, split_records, start_client, start_server,
    start_server_for, store, versioned,
};

/// The scheme of the certificate the group and suite matrix uses.
const MATRIX_SCHEME: SignatureScheme = SignatureScheme::MlDsa65;

/// Handshakes completed with an oracle since the running test started.
static HANDSHAKES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn handshake_done() {
    HANDSHAKES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Checks that the test completed `per_oracle` handshakes with each oracle.
fn completed(found: &[Oracle], per_oracle: usize, test: &str) {
    let done = HANDSHAKES.load(std::sync::atomic::Ordering::SeqCst);
    eprintln!("{test}: {done} handshakes with {} oracles", found.len());
    assert_eq!(
        done,
        per_oracle * found.len(),
        "{test}: handshakes completed"
    );
}

/// The oracles to test against, and the lock that keeps the other tests
/// of this file from starting theirs meanwhile.
fn found_oracles(test: &str) -> (Vec<Oracle>, std::sync::MutexGuard<'static, ()>) {
    let guard = support::one_at_a_time();
    HANDSHAKES.store(0, std::sync::atomic::Ordering::SeqCst);
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    (found, guard)
}

fn groups() -> Vec<NamedGroup> {
    NamedGroup::ALL
        .iter()
        .copied()
        .filter(|group| group.is_supported())
        .collect()
}

fn schemes() -> Vec<SignatureScheme> {
    SignatureScheme::ALL
        .iter()
        .copied()
        .filter(|scheme| scheme.is_supported())
        .collect()
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

/// `-key` and `-cert` for the self-signed fixture of `scheme`.
fn server_identity(scheme: SignatureScheme) -> Vec<String> {
    let dir = fixtures();
    let name = fixture_name(scheme);
    vec![
        "-key".into(),
        path_str(&dir.join(format!("self/{name}.key"))).into(),
        "-cert".into(),
        path_str(&dir.join(format!("self/{name}.pem"))).into(),
    ]
}

/// What one session with `s_server` found.
struct AsClient {
    connection_suite: Option<CipherSuite>,
    requested: Option<Vec<u16>>,
    group: Option<NamedGroup>,
    scheme: Option<SignatureScheme>,
    retried: bool,
    alpn: Option<Vec<u8>>,
    output: String,
    keylog_lines: usize,
}

/// Runs `s_server` with `args` and `-keylogfile`, connects an oxi-ssl
/// client built from `config`, lets `session` talk, and checks what the
/// server traced and logged against what the client negotiated.
fn as_client(
    oracle: &Oracle,
    dir: &Path,
    tag: &str,
    args: Vec<String>,
    config: ClientConfigBuilder,
    session: impl FnOnce(&mut Stream<TcpStream>, &mut Server),
) -> AsClient {
    let keylog = dir.join(format!("{tag}.client.keylog"));
    let _ = std::fs::remove_file(&keylog);
    let mut args = args;
    args.extend(["-keylogfile".into(), path_str(&keylog).into()]);
    let mut server = start_server(oracle, &args);
    let lines = Arc::new(Lines::default());
    let config = Arc::new(
        config
            .key_log(lines.clone())
            .build()
            .expect("client config"),
    );
    let mut stream = Stream::connect(config, connect(server.port))
        .unwrap_or_else(|err| panic!("{} {tag}: handshake: {err}", oracle.version));
    handshake_done();
    session(&mut stream, &mut server);
    let connection = stream.connection();
    let result = AsClient {
        connection_suite: connection.cipher_suite(),
        requested: connection
            .requested_signature_schemes()
            .map(<[u16]>::to_vec),
        group: connection.group(),
        scheme: connection.peer_signature_scheme(),
        retried: connection.hello_retried(),
        alpn: connection.alpn_protocol().map(<[u8]>::to_vec),
        output: String::new(),
        keylog_lines: 0,
    };
    drop(stream);
    let output = server.finish();
    std::fs::write(dir.join(format!("{tag}.trace")), &output).expect("trace written");
    let seen = traced(&output);
    let what = format!("{} {tag}", oracle.version);
    assert_eq!(
        Some(seen.suite.as_str()),
        result.connection_suite.map(CipherSuite::name),
        "{what}: suite"
    );
    assert_eq!(
        seen.group,
        result.group.map(NamedGroup::code),
        "{what}: group"
    );
    assert_eq!(
        Some(seen.scheme.as_str()),
        result.scheme.map(SignatureScheme::name),
        "{what}: scheme"
    );
    let keylog_lines = same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what);
    AsClient {
        output,
        keylog_lines,
        ..result
    }
}

/// The signature schemes of the CertificateRequest `s_server -trace`
/// printed, in its order: the code points after its
/// `signature_algorithms` line (TLS 1.3's extension, TLS 1.2's field).
fn traced_request_schemes(trace: &str) -> Vec<u16> {
    let mut lines = trace
        .lines()
        .skip_while(|line| !line.contains("CertificateRequest, Length"));
    let _ = lines
        .by_ref()
        .find(|line| line.contains("signature_algorithms"));
    lines
        .map_while(|line| {
            let (_, hex) = line.trim().strip_suffix(')')?.rsplit_once("(0x")?;
            u16::from_str_radix(hex, 16).ok()
        })
        .collect()
}

/// The request a `-www` server answers, and how its answer starts.
const REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";

/// Sends the request to a `-www` server and reads its page to the end.
fn get_page(stream: &mut Stream<TcpStream>, _: &mut Server) {
    stream.write_all(REQUEST).expect("request");
    let mut page = Vec::new();
    stream.read_to_end(&mut page).expect("page");
    assert!(page.starts_with(b"HTTP/1.0 200 ok\r\n"), "the page");
    assert!(stream.connection().peer_closed(), "close_notify");
    stream.close().expect("close_notify");
}

/// `-cipher` at security level 0 for TLS_AES_128_CCM_8_SHA256, whose 64-bit
/// tag OpenSSL takes at no higher level (openssl-ciphers(1)); nothing for
/// any other suite.
fn security_level(suite: CipherSuite) -> Vec<String> {
    match suite {
        CipherSuite::Aes128Ccm8Sha256 => {
            vec!["-cipher".into(), "DEFAULT:@SECLEVEL=0".into()]
        }
        _ => Vec::new(),
    }
}

fn www(suite: Option<CipherSuite>, groups: &str, identity: Vec<String>) -> Vec<String> {
    let mut args = strings(&["-tls1_3", "-www", "-groups", groups]);
    if let Some(suite) = suite {
        args.extend(["-ciphersuites".into(), suite.name().into()]);
        args.extend(security_level(suite));
    }
    args.extend(identity);
    args
}

/// What one session with `s_client` found.
struct AsServer {
    suite: Option<CipherSuite>,
    group: Option<NamedGroup>,
    stdout: Vec<u8>,
    peer_scheme: Option<SignatureScheme>,
    retried: bool,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
}

/// Serves one `s_client` connection with `config`, feeding `input` to the
/// client, and checks what the client printed and logged against what the
/// server negotiated.
fn as_server(
    oracle: &Oracle,
    dir: &Path,
    tag: &str,
    args: Vec<String>,
    config: ServerConfigBuilder,
    input: Vec<u8>,
    session: impl FnOnce(&mut Stream<TcpStream>) + Send + 'static,
) -> AsServer {
    let keylog = dir.join(format!("{tag}.server.keylog"));
    let _ = std::fs::remove_file(&keylog);
    let lines = Arc::new(Lines::default());
    let config = Arc::new(
        config
            .key_log(lines.clone())
            .build()
            .expect("server config"),
    );
    let (listener, port) = listen();
    let what = format!("{} {tag}", oracle.version);
    let server_what = what.clone();
    let server = thread::spawn(move || {
        let tcp = accept(&listener);
        let mut stream = Stream::accept(config, tcp)
            .unwrap_or_else(|err| panic!("{server_what}: handshake: {err}"));
        handshake_done();
        session(&mut stream);
        let connection = stream.connection();
        (
            connection.cipher_suite(),
            connection.group(),
            connection.signature_scheme(),
            connection.peer_signature_scheme(),
            connection.hello_retried(),
            connection.alpn_protocol().map(<[u8]>::to_vec),
            connection.server_name().map(String::from),
        )
    });
    let mut args = args;
    args.extend(["-keylogfile".into(), path_str(&keylog).into()]);
    let mut client = start_client(oracle, port, &args);
    let feeder = feed(client.stdin.take().expect("stdin"), input);
    let (suite, group, scheme, peer_scheme, retried, alpn, server_name) =
        server.join().expect("server thread");
    feeder.join().expect("feeder");
    let (stdout, stderr) = client.finish();
    std::fs::write(dir.join(format!("{tag}.brief")), &stderr).expect("brief written");
    let brief = brief(&stderr);
    let printed = |key: &str| brief.get(key).map(String::as_str);
    assert_eq!(printed("Verification"), Some("OK"), "{what}: {stderr}");
    assert_eq!(
        printed("Ciphersuite"),
        suite.map(CipherSuite::name),
        "{what}: suite"
    );
    assert_eq!(
        brief_group(&brief).as_deref(),
        group.map(NamedGroup::name),
        "{what}: group"
    );
    assert_eq!(
        printed("Signature type"),
        scheme.map(SignatureScheme::name),
        "{what}: scheme"
    );
    same_keylog(&lines.lines(), &oracle_keylog(&keylog), &what);
    AsServer {
        suite,
        group,
        stdout,
        peer_scheme,
        retried,
        alpn,
        server_name,
    }
}

/// `s_client` options that check the server's certificate against
/// `anchor`.
fn verifying(anchor: &str) -> Vec<String> {
    vec![
        "-tls1_3".into(),
        "-ign_eof".into(),
        "-CAfile".into(),
        path_str(&fixtures().join(anchor)).into(),
        "-verify_return_error".into(),
    ]
}

/// Reads "ping\n", answers "pong\n", and closes.
fn ping_pong(stream: &mut Stream<TcpStream>) {
    let mut ping = [0u8; 5];
    stream.read_exact(&mut ping).expect("ping");
    assert_eq!(&ping, b"ping\n");
    stream.write_all(b"pong\n").expect("pong");
    stream.close().expect("close_notify");
    let mut rest = Vec::new();
    stream
        .read_to_end(&mut rest)
        .expect("the client's close_notify");
}

fn server_config(certified: CertifiedKey) -> ServerConfigBuilder {
    ServerConfig::builder(vec![certified])
}

/// A client checking the server with `verifier` against the name every
/// fixture certificate carries, `localhost`.
fn client_config(verifier: Arc<dyn CertificateVerifier>) -> ClientConfigBuilder {
    ClientConfig::builder(verifier).server_name("localhost")
}

#[test]
fn every_group_and_suite_as_client() {
    let (found, _one_at_a_time) = found_oracles("every_group_and_suite_as_client");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let mut handshakes = 0;
        for group in groups() {
            for &suite in CipherSuite::ALL {
                let config = client_config(self_verifier(MATRIX_SCHEME))
                    .cipher_suites(&[suite])
                    .groups(&[group])
                    .key_shares(&[group]);
                let tag = format!("{}-{}", group.name(), suite.name());
                let args = www(Some(suite), group.name(), server_identity(MATRIX_SCHEME));
                let run = as_client(oracle, &dir, &tag, args, config, get_page);
                assert_eq!(run.group, Some(group));
                assert_eq!(run.scheme, Some(MATRIX_SCHEME));
                assert!(!run.retried);
                handshakes += 1;
            }
        }
        eprintln!("{}: {handshakes} handshakes as client", oracle.version);
        assert_eq!(handshakes, groups().len() * CipherSuite::ALL.len());
    }
    completed(
        &found,
        CipherSuite::ALL.len() * groups().len(),
        "every_group_and_suite_as_client",
    );
}

#[test]
fn every_group_and_suite_as_server() {
    let (found, _one_at_a_time) = found_oracles("every_group_and_suite_as_server");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let mut handshakes = 0;
        for group in groups() {
            for &suite in CipherSuite::ALL {
                let config = server_config(self_certified(MATRIX_SCHEME))
                    .cipher_suites(&[suite])
                    .groups(&[group]);
                let mut args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
                args.extend([
                    "-ciphersuites".into(),
                    suite.name().into(),
                    "-groups".into(),
                    group.name().into(),
                ]);
                args.extend(security_level(suite));
                let tag = format!("{}-{}", group.name(), suite.name());
                let run = as_server(
                    oracle,
                    &dir,
                    &tag,
                    args,
                    config,
                    b"ping\n".to_vec(),
                    ping_pong,
                );
                assert_eq!(run.stdout, b"pong\n");
                assert!(!run.retried);
                handshakes += 1;
            }
        }
        eprintln!("{}: {handshakes} handshakes as server", oracle.version);
        assert_eq!(handshakes, groups().len() * CipherSuite::ALL.len());
    }
    completed(
        &found,
        CipherSuite::ALL.len() * groups().len(),
        "every_group_and_suite_as_server",
    );
}

#[test]
fn every_signature_scheme_both_roles() {
    let (found, _one_at_a_time) = found_oracles("every_signature_scheme_both_roles");
    let mut total = 0;
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let mut handshakes = 0;
        let mut skipped = 0;
        for scheme in schemes() {
            if !oracle_has_scheme(oracle, scheme) {
                eprintln!(
                    "SKIP {}: {} is not a TLS scheme of this oracle",
                    oracle.version,
                    scheme.name()
                );
                skipped += 1;
                continue;
            }
            let config = client_config(self_verifier(scheme))
                .groups(&[NamedGroup::X25519MlKem768])
                .key_shares(&[NamedGroup::X25519MlKem768])
                .signature_schemes(&[scheme]);
            let args = www(None, "X25519MLKEM768", server_identity(scheme));
            let run = as_client(oracle, &dir, scheme.name(), args, config, get_page);
            assert_eq!(run.scheme, Some(scheme));

            let config =
                server_config(self_certified(scheme)).groups(&[NamedGroup::X25519MlKem768]);
            let mut args = verifying(&format!("self/{}.pem", fixture_name(scheme)));
            args.extend(strings(&[
                "-groups",
                "X25519MLKEM768",
                "-sigalgs",
                scheme.name(),
            ]));
            let run = as_server(
                oracle,
                &dir,
                scheme.name(),
                args,
                config,
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert_eq!(run.stdout, b"pong\n");
            handshakes += 2;
        }
        eprintln!(
            "{}: {handshakes} handshakes over {} schemes, {skipped} skipped",
            oracle.version,
            schemes().len()
        );
        assert_eq!(handshakes + 2 * skipped, 2 * schemes().len());
        total += handshakes;
    }
    let done = HANDSHAKES.load(std::sync::atomic::Ordering::SeqCst);
    eprintln!("every_signature_scheme_both_roles: {done} handshakes");
    assert_eq!(done, total, "handshakes completed");
}

#[test]
fn a_three_level_ml_dsa_chain_both_roles() {
    let (found, _one_at_a_time) = found_oracles("a_three_level_ml_dsa_chain_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let (_, root) = chain_certified();
        let chain = |name: &str| path_str(&fixtures().join(format!("chain/{name}"))).to_string();
        let mut args = www(None, "X25519MLKEM768", Vec::new());
        args.extend([
            "-key".into(),
            chain("leaf.key"),
            "-cert".into(),
            chain("leaf.pem"),
        ]);
        args.extend(["-cert_chain".into(), chain("intermediate.pem")]);
        let config = client_config(root);
        let run = as_client(oracle, &dir, "chain", args, config, get_page);
        assert_eq!(run.scheme, Some(SignatureScheme::MlDsa44));

        let (certified, _) = chain_certified();
        let mut args = verifying("chain/root.pem");
        args.extend(strings(&["-verify_hostname", "localhost"]));
        let run = as_server(
            oracle,
            &dir,
            "chain",
            args,
            server_config(certified),
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert_eq!(run.stdout, b"pong\n");
        eprintln!("{}: 2 handshakes over the chain", oracle.version);
    }
    completed(&found, 2, "a_three_level_ml_dsa_chain_both_roles");
}

#[test]
fn hello_retry_requests_both_roles() {
    let (found, _one_at_a_time) = found_oracles("hello_retry_requests_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let identity = || server_identity(MATRIX_SCHEME);
        // The oracle asks for a share of the one group it takes.
        let config = client_config(self_verifier(MATRIX_SCHEME))
            .groups(&[NamedGroup::X25519, NamedGroup::X25519MlKem768])
            .key_shares(&[NamedGroup::X25519]);
        let run = as_client(
            oracle,
            &dir,
            "hrr-group",
            www(None, "X25519MLKEM768", identity()),
            config,
            get_page,
        );
        assert!(run.retried && run.group == Some(NamedGroup::X25519MlKem768));
        // The oracle sends a cookie (`-stateless`) and then closes the
        // connection, which `s_client` cannot finish either: check that the
        // second ClientHello echoes the oracle's cookie.
        let echoed = cookie_echo(oracle, identity());
        assert!(echoed > 0, "{}: the cookie", oracle.version);

        // oxi-ssl asks the oracle for a share.
        let config =
            server_config(self_certified(MATRIX_SCHEME)).groups(&[NamedGroup::X25519MlKem768]);
        let mut args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
        args.extend(strings(&["-groups", "x25519:X25519MLKEM768"]));
        let run = as_server(
            oracle,
            &dir,
            "hrr-group",
            args,
            config,
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert!(run.retried);
        // oxi-ssl sends a cookie.
        let config = server_config(self_certified(MATRIX_SCHEME)).hello_retry_cookie(true);
        let args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
        let run = as_server(
            oracle,
            &dir,
            "hrr-cookie",
            args,
            config,
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert!(run.retried);
        // Each AES-CCM suite through a HelloRetryRequest, both roles.
        for suite in [CipherSuite::Aes128CcmSha256, CipherSuite::Aes128Ccm8Sha256] {
            let tag = format!("hrr-{}", suite.name());
            let config = client_config(self_verifier(MATRIX_SCHEME))
                .cipher_suites(&[suite])
                .groups(&[NamedGroup::X25519, NamedGroup::X25519MlKem768])
                .key_shares(&[NamedGroup::X25519]);
            let args = www(Some(suite), "X25519MLKEM768", identity());
            let run = as_client(oracle, &dir, &tag, args, config, get_page);
            assert!(run.retried && run.connection_suite == Some(suite), "{tag}");
            let config = server_config(self_certified(MATRIX_SCHEME))
                .cipher_suites(&[suite])
                .groups(&[NamedGroup::X25519MlKem768]);
            let mut args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
            args.extend(strings(&["-groups", "x25519:X25519MLKEM768"]));
            args.extend(["-ciphersuites".into(), suite.name().into()]);
            args.extend(security_level(suite));
            let run = as_server(
                oracle,
                &dir,
                &tag,
                args,
                config,
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert!(run.retried && run.suite == Some(suite), "{tag}");
        }
        // An FFDHE share asked for, both roles: oxi-ssl's client shares
        // x25519 and lists ffdhe2048 to `-groups ffdhe2048`, and `s_client
        // -groups x25519:ffdhe3072`, sharing x25519, meets a server of
        // ffdhe3072 alone.
        let config = client_config(self_verifier(MATRIX_SCHEME))
            .groups(&[NamedGroup::X25519, NamedGroup::Ffdhe2048])
            .key_shares(&[NamedGroup::X25519]);
        let args = www(None, "ffdhe2048", identity());
        let run = as_client(oracle, &dir, "hrr-ffdhe2048", args, config, get_page);
        assert!(run.retried && run.group == Some(NamedGroup::Ffdhe2048));
        let config = server_config(self_certified(MATRIX_SCHEME)).groups(&[NamedGroup::Ffdhe3072]);
        let mut args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
        args.extend(strings(&["-groups", "x25519:ffdhe3072"]));
        let run = as_server(
            oracle,
            &dir,
            "hrr-ffdhe3072",
            args,
            config,
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert!(run.retried);
        eprintln!(
            "{}: 9 handshakes with a HelloRetryRequest, and the oracle's {echoed}-byte cookie echoed",
            oracle.version
        );
    }
    completed(&found, 9, "hello_retry_requests_both_roles");
}

/// The group each side picks when a client lists FFDHE groups among
/// others, against each oracle in both roles: the oracle's server with its
/// default groups and oxi-ssl's client, and oxi-ssl's server, default or
/// set as `-groups` sets OpenSSL's, and `s_client`. Each expected group,
/// and whether a HelloRetryRequest came first, is what the oracle's server
/// answers its own client with (docs/research/tls13-oracle.md, "FFDHE").
#[test]
fn ffdhe_among_other_groups_both_roles() {
    use NamedGroup::{Ffdhe2048, Ffdhe3072, X25519, X25519MlKem768};
    let (found, _one_at_a_time) = found_oracles("ffdhe_among_other_groups_both_roles");
    let as_client_cases: [(&[NamedGroup], &[NamedGroup], NamedGroup, bool); 5] = [
        (&[Ffdhe2048, X25519], &[Ffdhe2048], X25519, true),
        (&[X25519, Ffdhe2048], &[X25519], X25519, false),
        (&[Ffdhe3072, Ffdhe2048], &[Ffdhe3072], Ffdhe3072, false),
        (&[Ffdhe2048], &[Ffdhe2048], Ffdhe2048, false),
        (&[Ffdhe2048, Ffdhe3072], &[Ffdhe3072], Ffdhe3072, false),
    ];
    type Server = fn(ServerConfigBuilder) -> ServerConfigBuilder;
    let as_server_cases: [(&str, Server, &str, NamedGroup, bool); 8] = [
        ("default", |s| s, "ffdhe2048:x25519", X25519, true),
        ("default", |s| s, "ffdhe2048:*ffdhe3072", Ffdhe3072, false),
        ("default", |s| s, "ffdhe2048", Ffdhe2048, false),
        ("default", |s| s, "", X25519MlKem768, false),
        ("ffdhe2048", |s| s.groups(&[Ffdhe2048]), "", Ffdhe2048, true),
        (
            "x25519/ffdhe2048",
            |s| s.group_tuples(&[&[X25519], &[Ffdhe2048]]),
            "ffdhe2048:x25519",
            X25519,
            true,
        ),
        (
            "x25519:ffdhe2048",
            |s| s.groups(&[X25519, Ffdhe2048]),
            "ffdhe2048:x25519",
            Ffdhe2048,
            false,
        ),
        (
            "ffdhe2048:ffdhe3072",
            |s| s.groups(&[Ffdhe2048, Ffdhe3072]),
            "*ffdhe3072:*ffdhe2048",
            Ffdhe3072,
            false,
        ),
    ];
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        for (at, (groups, shares, group, retried)) in as_client_cases.into_iter().enumerate() {
            let tag = format!("ffdhe-mixed-client-{at}");
            let config = client_config(self_verifier(MATRIX_SCHEME))
                .groups(groups)
                .key_shares(shares);
            let mut args = strings(&["-tls1_3", "-www"]);
            args.extend(server_identity(MATRIX_SCHEME));
            let run = as_client(oracle, &dir, &tag, args, config, get_page);
            assert_eq!((run.group, run.retried), (Some(group), retried), "{tag}");
        }
        for (at, (server, set, client, group, retried)) in as_server_cases.into_iter().enumerate() {
            let tag = format!("ffdhe-mixed-server-{at}");
            let config = set(server_config(self_certified(MATRIX_SCHEME)));
            let mut args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
            if !client.is_empty() {
                args.extend(strings(&["-groups", client]));
            }
            let run = as_server(
                oracle,
                &dir,
                &tag,
                args,
                config,
                b"ping\n".to_vec(),
                ping_pong,
            );
            let picked = run.group.map(|group| (group, run.retried));
            assert_eq!(picked, Some((group, retried)), "{tag}: server {server}");
        }
    }
    completed(&found, 13, "ffdhe_among_other_groups_both_roles");
}

#[test]
fn client_authentication_both_roles() {
    let (found, _one_at_a_time) = found_oracles("client_authentication_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let client_scheme = SignatureScheme::MlDsa44;
        let mut args = www(None, "X25519MLKEM768", server_identity(MATRIX_SCHEME));
        args.extend([
            "-Verify".into(),
            "1".into(),
            "-CAfile".into(),
            path_str(&fixtures().join(format!("self/{}.pem", client_scheme.name()))).into(),
            "-verify_return_error".into(),
        ]);
        let config = client_config(self_verifier(MATRIX_SCHEME))
            .client_certificate(self_certified(client_scheme));
        let run = as_client(oracle, &dir, "client-auth", args, config, get_page);
        assert!(
            run.output.contains("Signature Algorithm: mldsa44 (0x0904)"),
            "{}: the oracle traced the client's CertificateVerify",
            oracle.version
        );
        let traced = traced_request_schemes(&run.output);
        assert!(traced.len() > 10, "{}: {traced:?}", oracle.version);
        assert_eq!(
            run.requested,
            Some(traced),
            "{}: the CertificateRequest's schemes",
            oracle.version
        );

        let client_scheme = SignatureScheme::EcdsaSecp256r1Sha256;
        let verifier: Arc<dyn CertificateVerifier> = self_client_verifier(client_scheme);
        let config = server_config(self_certified(MATRIX_SCHEME))
            .client_auth(ClientAuth::Required(verifier));
        let mut args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
        let name = client_scheme.name();
        args.extend([
            "-cert".into(),
            path_str(&fixtures().join(format!("self/{name}.pem"))).into(),
            "-key".into(),
            path_str(&fixtures().join(format!("self/{name}.key"))).into(),
        ]);
        let run = as_server(
            oracle,
            &dir,
            "client-auth",
            args,
            config,
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert_eq!(run.peer_scheme, Some(client_scheme));
        eprintln!(
            "{}: 2 handshakes with client authentication",
            oracle.version
        );
    }
    completed(&found, 2, "client_authentication_both_roles");
}

/// With no suites set, oxi-ssl's client offers ChaCha20-Poly1305 first,
/// which the oracle's server takes, as it follows the client's order; and
/// oxi-ssl's server picks ChaCha20-Poly1305 over the AES-256-GCM a default
/// `s_client` lists first, as it follows its own order
/// (`tls13-oracle.md`, suite order).
#[test]
fn default_suites_put_chacha20_poly1305_first_both_roles() {
    let test = "default_suites_put_chacha20_poly1305_first_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let chacha = CipherSuite::ChaCha20Poly1305Sha256;
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let args = www(None, "X25519MLKEM768", server_identity(MATRIX_SCHEME));
        let config = client_config(self_verifier(MATRIX_SCHEME));
        let run = as_client(oracle, &dir, "default-suites", args, config, get_page);
        assert_eq!(run.connection_suite, Some(chacha), "{}", oracle.version);

        let args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
        let config = server_config(self_certified(MATRIX_SCHEME));
        let run = as_server(
            oracle,
            &dir,
            "default-suites",
            args,
            config,
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert_eq!(run.suite, Some(chacha), "{}", oracle.version);
    }
    completed(&found, 2, test);
}

#[test]
fn alpn_and_sni_both_roles() {
    let (found, _one_at_a_time) = found_oracles("alpn_and_sni_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let mut args = www(None, "X25519MLKEM768", server_identity(MATRIX_SCHEME));
        args.extend(strings(&["-alpn", "h2,http/1.1"]));
        if oracle.at_least(4, 0) {
            let mut second = server_identity(MATRIX_SCHEME);
            second[0] = "-key2".into();
            second[2] = "-cert2".into();
            args.extend(second);
            args.extend(strings(&["-servername", "localhost"]));
        } else {
            // 3.5.10 writes no key log line for a connection that its
            // `-servername` match moved to the `-cert2` context.
            eprintln!("NOTE {}: s_server runs without -servername", oracle.version);
        }
        let config = ClientConfig::builder(self_verifier(MATRIX_SCHEME))
            .alpn_protocols(&[b"http/1.1", b"h2"])
            .server_name("localhost");
        let run = as_client(oracle, &dir, "alpn-sni", args, config, get_page);
        assert_eq!(run.alpn.as_deref(), Some(&b"h2"[..]));
        assert!(
            run.output.contains("server_name"),
            "the oracle traced the server name"
        );

        let config = server_config(self_certified(MATRIX_SCHEME)).alpn_protocols(&[b"h2"]);
        let mut args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
        args.extend(strings(&[
            "-alpn",
            "http/1.1,h2",
            "-servername",
            "localhost",
            "-verify_hostname",
            "localhost",
        ]));
        let run = as_server(
            oracle,
            &dir,
            "alpn-sni",
            args,
            config,
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert_eq!(run.alpn.as_deref(), Some(&b"h2"[..]));
        assert_eq!(run.server_name.as_deref(), Some("localhost"));
        eprintln!("{}: 2 handshakes with ALPN and SNI", oracle.version);
    }
    completed(&found, 2, "alpn_and_sni_both_roles");
}

#[test]
fn key_updates_both_roles() {
    let (found, _one_at_a_time) = found_oracles("key_updates_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let config = client_config(self_verifier(MATRIX_SCHEME));
        let args = www(None, "X25519MLKEM768", server_identity(MATRIX_SCHEME));
        let run = as_client(
            oracle,
            &dir,
            "key-update",
            args,
            config,
            |stream, server| {
                stream.update_keys(true).expect("key update");
                get_page(stream, server);
            },
        );
        assert!(
            run.output.contains("KeyUpdate"),
            "the oracle traced the KeyUpdates"
        );
        assert_eq!(run.keylog_lines, 7, "two new generations logged");

        let config = server_config(self_certified(MATRIX_SCHEME));
        let mut args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
        args.push("-adv".into());
        let run = as_server(
            oracle,
            &dir,
            "key-update",
            args,
            config,
            b"{keyup:req}ping\n".to_vec(),
            |stream| {
                let mut ping = [0u8; 5];
                stream.read_exact(&mut ping).expect("ping");
                stream.update_keys(true).expect("key update");
                stream.write_all(b"pong\n").expect("pong");
                stream.close().expect("close_notify");
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).expect("close_notify");
            },
        );
        assert_eq!(run.stdout, b"pong\n");
        eprintln!("{}: 2 handshakes with KeyUpdate both ways", oracle.version);
    }
    completed(&found, 2, "key_updates_both_roles");
}

/// The data of extension `code` in a ClientHello or ServerHello message.
fn hello_extension(message: &[u8], code: u16) -> Option<Vec<u8>> {
    let body = message.get(4..)?;
    let session_at = 2 + 32;
    let mut at = session_at + 1 + usize::from(*body.get(session_at)?);
    if message[0] == 1 {
        let suites = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
        at += 2 + suites;
        at += 1 + usize::from(body[at]);
    } else {
        at += 3;
    }
    let end = at + 2 + usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 2;
    while at + 4 <= end {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        if kind == code {
            return Some(body[at + 4..at + 4 + len].to_vec());
        }
        at += 4 + len;
    }
    None
}

/// The handshake messages in the plaintext records of `bytes`.
fn plaintext_messages(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut deframer = Deframer::new();
    deframer.push(bytes);
    let mut reassembler = HandshakeReassembler::new(1 << 20);
    while let Ok(Some(record)) = deframer.next_record() {
        if record.content_type == ContentType::Handshake {
            reassembler.push(record.fragment);
        }
    }
    let mut messages = Vec::new();
    while let Ok(Some(message)) = reassembler.next_message() {
        messages.push(message.encoded.to_vec());
    }
    messages
}

/// Connects an oxi-ssl client to `s_server -stateless`, and returns the
/// length of the cookie its second ClientHello echoes from the oracle's
/// HelloRetryRequest.
fn cookie_echo(oracle: &Oracle, identity: Vec<String>) -> usize {
    let mut args = strings(&["-tls1_3", "-stateless", "-groups", "X25519MLKEM768:x25519"]);
    args.extend(identity);
    let server = start_server(oracle, &args);
    let mut tcp = connect(server.port);
    let config = client_config(self_verifier(MATRIX_SCHEME))
        .build()
        .expect("config");
    let mut client =
        Connection::client(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng), now())
            .expect("client");
    tcp.write_all(&client.take_output()).expect("ClientHello");
    let mut received = Vec::new();
    let mut buffer = vec![0u8; 1 << 16];
    while !client.has_output() {
        let read = tcp.read(&mut buffer).expect("HelloRetryRequest");
        assert!(read > 0, "the oracle closed before its HelloRetryRequest");
        received.extend_from_slice(&buffer[..read]);
        client
            .receive(&buffer[..read], now())
            .expect("HelloRetryRequest");
    }
    assert!(client.hello_retried());
    let retry = plaintext_messages(&received);
    let cookie = hello_extension(&retry[0], 44).expect("the oracle's cookie");
    let second = plaintext_messages(&client.take_output());
    let echoed = hello_extension(&second[0], 44).expect("the echoed cookie");
    assert_eq!(cookie, echoed);
    let _ = tcp.write_all(&second.concat());
    drop(tcp);
    let output = server.finish();
    assert!(output.contains("cookie"), "the oracle traced its cookie");
    cookie.len() - 2
}

/// A mebibyte of text lines, which `s_server -rev` echoes reversed.
fn mebibyte() -> Vec<u8> {
    let mut data = Vec::with_capacity(1 << 20);
    let mut line = 0u32;
    while data.len() < 1 << 20 {
        let text =
            format!("{line:08} the quick brown fox jumps over the lazy dog 0123456789abcdef\n");
        data.extend_from_slice(text.as_bytes());
        line += 1;
    }
    data.truncate(1 << 20);
    let last = data.len() - 1;
    data[last] = b'\n';
    data
}

fn reversed_lines(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for line in data.split_inclusive(|&byte| byte == b'\n') {
        let text = line.strip_suffix(b"\n").unwrap_or(line);
        out.extend(text.iter().rev());
        out.push(b'\n');
    }
    out
}

#[test]
fn a_mebibyte_each_way_and_close_notify_both_roles() {
    let (found, _one_at_a_time) = found_oracles("a_mebibyte_each_way_and_close_notify_both_roles");
    for oracle in &found {
        let dir = scratch(oracle, "tls13_handshake_oracle");
        let data = mebibyte();
        let expected = reversed_lines(&data);
        let mut args = strings(&["-tls1_3", "-rev", "-groups", "X25519MLKEM768"]);
        args.extend(server_identity(MATRIX_SCHEME));
        let config = client_config(self_verifier(MATRIX_SCHEME));
        let sent = data.clone();
        as_client(oracle, &dir, "mebibyte", args, config, move |stream, _| {
            let mut back = vec![0u8; expected.len()];
            let tcp_writer = stream;
            tcp_writer.write_all(&sent).expect("a mebibyte out");
            tcp_writer.read_exact(&mut back).expect("a mebibyte back");
            assert!(back == expected, "the reversed lines");
            tcp_writer.close().expect("close_notify");
            let mut rest = Vec::new();
            let _ = tcp_writer.read_to_end(&mut rest);
        });

        let config = server_config(self_certified(MATRIX_SCHEME));
        let args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
        let len = data.len();
        let run = as_server(
            oracle,
            &dir,
            "mebibyte",
            args,
            config,
            data.clone(),
            move |stream| {
                let mut received = vec![0u8; len];
                stream.read_exact(&mut received).expect("a mebibyte in");
                stream.write_all(&received).expect("a mebibyte back");
                stream.close().expect("close_notify");
                let mut rest = Vec::new();
                stream
                    .read_to_end(&mut rest)
                    .expect("the client's close_notify");
                assert!(stream.connection().peer_closed());
            },
        );
        assert!(
            run.stdout == data,
            "{}: the echoed mebibyte",
            oracle.version
        );
        eprintln!("{}: 2 handshakes carrying 1 MiB each way", oracle.version);
    }
    completed(&found, 2, "a_mebibyte_each_way_and_close_notify_both_roles");
}

/// How oxi-ssl's server breaks its own flight before `s_client` sees it.
#[derive(Clone, Copy, Debug)]
enum Break {
    FinishedByte,
    CertificateVerifyByte,
}

/// Opens the protected records of a server flight under `secret`, lets
/// `change` edit its messages, and seals them again.
fn rewrite_flight(flight: &[u8], suite: CipherSuite, secret: &[u8], change: Break) -> Vec<u8> {
    let keys = || {
        TrafficSecret::from_bytes(suite, secret)
            .expect("secret")
            .traffic_keys()
            .expect("keys")
    };
    let mut opener = Opener::new(keys());
    let mut deframer = Deframer::new();
    deframer.push(flight);
    let mut out = Vec::new();
    let mut plaintext = Vec::new();
    while let Some(record) = deframer.next_record().expect("records") {
        if record.content_type == ContentType::ApplicationData {
            plaintext.extend_from_slice(opener.open(record).expect("opens").content);
        } else {
            out.extend_from_slice(&record.header);
            out.extend_from_slice(record.fragment);
        }
    }
    let mut reassembler = HandshakeReassembler::new(1 << 20);
    reassembler.push(&plaintext);
    let mut messages = Vec::new();
    while let Some(message) = reassembler.next_message().expect("messages") {
        messages.push(message.encoded.to_vec());
    }
    let target = match change {
        Break::FinishedByte => 20,
        Break::CertificateVerifyByte => 15,
    };
    let message = messages
        .iter_mut()
        .find(|message| message[0] == target)
        .expect("the message to break");
    let last = message.len() - 1;
    message[last] ^= 1;
    let mut sealer = Sealer::new(keys());
    for chunk in messages.concat().chunks(1 << 14) {
        let _ = sealer
            .seal(ContentType::Handshake, chunk, 0, &mut out)
            .expect("seals");
    }
    out
}

/// The alert `s_client` sent, and whether it came protected under
/// `secret` rather than in the clear.
fn client_alert(
    bytes: &[u8],
    suite: CipherSuite,
    secret: &[u8],
) -> Option<(AlertDescription, bool)> {
    let keys = TrafficSecret::from_bytes(suite, secret)
        .expect("secret")
        .traffic_keys()
        .expect("keys");
    let mut opener = Opener::new(keys);
    let mut deframer = Deframer::new();
    deframer.push(bytes);
    let mut alert = None;
    while let Ok(Some(record)) = deframer.next_record() {
        match record.content_type {
            ContentType::Alert => {
                alert = Some((AlertDescription::from_code(record.fragment[1]), false));
            }
            ContentType::ApplicationData => {
                if let Ok(opened) = opener.open(record)
                    && opened.content_type == ContentType::Alert
                {
                    alert = Some((AlertDescription::from_code(opened.content[1]), true));
                }
            }
            _ => {}
        }
    }
    alert
}

#[test]
fn s_client_refuses_a_broken_finished_or_certificate_verify() {
    let (found, _one_at_a_time) =
        found_oracles("s_client_refuses_a_broken_finished_or_certificate_verify");
    for oracle in &found {
        for change in [Break::FinishedByte, Break::CertificateVerifyByte] {
            let lines = Arc::new(Lines::default());
            let suite = CipherSuite::Aes128GcmSha256;
            let config = server_config(self_certified(MATRIX_SCHEME))
                .cipher_suites(&[suite])
                .key_log(lines.clone())
                .build()
                .expect("config");
            let (listener, port) = listen();
            let args = verifying(&format!("self/{}.pem", fixture_name(MATRIX_SCHEME)));
            let client = start_client(oracle, port, &args);
            let mut tcp = accept(&listener);
            let mut server =
                Connection::server(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng));
            let mut buffer = vec![0u8; 1 << 16];
            while !server.has_output() {
                let read = tcp.read(&mut buffer).expect("ClientHello");
                assert!(read > 0, "the client closed");
                server.receive(&buffer[..read], now()).expect("ClientHello");
            }
            let flight = server.take_output();
            let secret = secret_of(&lines, "SERVER_HANDSHAKE_TRAFFIC_SECRET");
            tcp.write_all(&rewrite_flight(&flight, suite, &secret, change))
                .expect("flight");
            let mut answer = Vec::new();
            let _ = tcp.read_to_end(&mut answer);
            let (_, stderr) = client.finish();
            let secret = secret_of(&lines, "CLIENT_HANDSHAKE_TRAFFIC_SECRET");
            let alert = client_alert(&answer, suite, &secret);
            // The alert comes in the clear, from a client that has no keys
            // in use yet; the server reads it as the client's alert.
            assert_eq!(
                server.receive(&answer, now()),
                Err(oxi_ssl::tls::Error::PeerAlert(
                    AlertDescription::DecryptError
                )),
                "{}: {change:?}",
                oracle.version
            );
            eprintln!(
                "{}: {change:?}: s_client answers {alert:?}; {}",
                oracle.version,
                stderr
                    .lines()
                    .find(|line| line.contains("error"))
                    .unwrap_or("")
            );
            assert_eq!(
                alert.map(|(description, _protected)| description),
                Some(AlertDescription::DecryptError),
                "{}: {change:?}",
                oracle.version
            );
        }
    }
}

fn secret_of(lines: &Lines, label: &str) -> Vec<u8> {
    let line = lines
        .lines()
        .into_iter()
        .find(|line| line.starts_with(&format!("{label} ")))
        .expect("logged");
    hex(line.rsplit(' ').next().expect("secret")).expect("hex")
}

/// A record oxi-ssl's client sends `s_server` in place of its own, and the
/// answer each oracle gives (docs/research/tls13-oracle.md).
#[derive(Clone, Copy, Debug)]
enum Probe {
    /// An application_data record in the clear whose header claims
    /// 2^14 + 1 bytes, as the first record.
    OversizedPlaintextApplicationData,
    /// The alert `handshake_failure` in the clear in place of the client's
    /// Finished.
    ClearAlertInTheHandshake,
    /// A protected record of the tag alone: an empty inner plaintext.
    EmptyInnerPlaintext,
    /// The client's Finished record with its version changed to 0x0301.
    ProtectedRecordVersion0301,
    /// The alert `handshake_failure` in the clear after the handshake.
    ClearAlertAfterTheHandshake,
}

/// Runs `probe` against `s_server` and returns the alert it answered with,
/// if any, and whether it came protected.
fn record_probe(oracle: &Oracle, probe: Probe) -> Option<(AlertDescription, bool)> {
    let suite = CipherSuite::Aes128GcmSha256;
    let mut args = strings(&[
        "-tls1_3",
        "-groups",
        "x25519",
        "-ciphersuites",
        suite.name(),
    ]);
    args.extend(server_identity(MATRIX_SCHEME));
    let server = start_server(oracle, &args);
    let mut tcp = connect(server.port);
    let lines = Arc::new(Lines::default());
    let config = client_config(self_verifier(MATRIX_SCHEME))
        .cipher_suites(&[suite])
        .groups(&[NamedGroup::X25519])
        .key_shares(&[NamedGroup::X25519])
        .key_log(lines.clone())
        .build()
        .expect("config");
    let mut client =
        Connection::client(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng), now())
            .expect("client");
    let mut buffer = vec![0u8; 1 << 16];
    let hello = client.take_output();
    let injected = if let Probe::OversizedPlaintextApplicationData = probe {
        vec![23, 3, 3, 0x40, 0x01]
    } else {
        tcp.write_all(&hello).expect("ClientHello");
        while client.is_handshaking() {
            let read = tcp.read(&mut buffer).expect("the server's flight");
            assert!(read > 0, "the oracle closed");
            client
                .receive(&buffer[..read], now())
                .expect("the server's flight");
        }
        let flight = client.take_output();
        match probe {
            Probe::ClearAlertInTheHandshake => vec![21, 3, 3, 0, 2, 2, 40],
            Probe::EmptyInnerPlaintext => {
                let keys = TrafficSecret::from_bytes(
                    suite,
                    &secret_of(&lines, "CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
                )
                .expect("secret")
                .traffic_keys()
                .expect("keys");
                let key: &[u8; 16] = keys.key().try_into().expect("AES-128 key");
                let header = [23, 3, 3, 0, 16];
                let tag =
                    <oxi_ssl::symm::Aes128Gcm as oxi_ssl::symm::Aead>::seal_in_place_detached(
                        &oxi_ssl::symm::Aes128Gcm::new(key),
                        keys.iv(),
                        &header,
                        &mut [],
                    )
                    .expect("seals");
                let mut record = header.to_vec();
                record.extend_from_slice(tag.as_bytes());
                record
            }
            Probe::ProtectedRecordVersion0301 => {
                let mut changed = flight;
                // The compatibility change_cipher_spec comes first.
                let at = 6;
                assert_eq!(changed[at], 23, "the protected Finished");
                changed[at + 2] = 1;
                changed
            }
            Probe::ClearAlertAfterTheHandshake => {
                tcp.write_all(&flight).expect("the client's Finished");
                vec![21, 3, 3, 0, 2, 2, 40]
            }
            Probe::OversizedPlaintextApplicationData => Vec::new(),
        }
    };
    let _ = tcp.write_all(&injected);
    let mut answer = Vec::new();
    let _ = tcp.read_to_end(&mut answer);
    drop(tcp);
    drop(server.finish());
    let alert = match lines.lines().is_empty() {
        true => client_alert(&answer, suite, &[0; 32]),
        false => client_alert(
            &answer,
            suite,
            &secret_of(&lines, "SERVER_TRAFFIC_SECRET_0"),
        ),
    };
    eprintln!("{}: {probe:?}: s_server answers {alert:?}", oracle.version);
    alert
}

#[test]
fn s_server_answers_broken_records() {
    let (found, _one_at_a_time) = found_oracles("s_server_answers_broken_records");
    for oracle in &found {
        let expected = [
            (
                Probe::OversizedPlaintextApplicationData,
                Some((AlertDescription::RecordOverflow, false)),
            ),
            (Probe::ClearAlertInTheHandshake, None),
            (
                Probe::EmptyInnerPlaintext,
                Some((AlertDescription::BadRecordMac, true)),
            ),
            (
                Probe::ProtectedRecordVersion0301,
                Some((AlertDescription::DecodeError, true)),
            ),
            (
                Probe::ClearAlertAfterTheHandshake,
                Some((AlertDescription::UnexpectedMessage, true)),
            ),
        ];
        for (probe, answer) in expected {
            assert_eq!(
                record_probe(oracle, probe),
                answer,
                "{}: {probe:?}",
                oracle.version
            );
        }
    }
}

/// What a server answered a ClientHello with: its first record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    ServerHello,
    HelloRetryRequest,
    Alert(AlertDescription),
}

/// The answer in the first record of `bytes`.
fn answer(bytes: &[u8]) -> Option<Answer> {
    let mut deframer = Deframer::new();
    deframer.push(bytes);
    let record = deframer.next_record().ok()??;
    match record.content_type {
        ContentType::Alert => Some(Answer::Alert(AlertDescription::from_code(
            *record.fragment.get(1)?,
        ))),
        ContentType::Handshake => {
            let random = record.fragment.get(6..38)?;
            Some(if random.starts_with(&[0xcf, 0x21, 0xad, 0x74]) {
                Answer::HelloRetryRequest
            } else {
                Answer::ServerHello
            })
        }
        _ => None,
    }
}

/// A ClientHello message with its legacy_version and extensions changed.
fn rewritten_hello(
    message: &[u8],
    legacy_version: u16,
    change: impl FnOnce(&mut Vec<(u16, Vec<u8>)>),
) -> Vec<u8> {
    let body = &message[4..];
    let mut at = 2 + 32;
    at += 1 + usize::from(body[at]);
    at += 2 + usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 1 + usize::from(body[at]);
    let fixed = &body[2..at];
    let mut extensions = Vec::new();
    let mut rest = &body[at + 2..];
    while let [high, low, len_high, len_low, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*len_high, *len_low]));
        extensions.push((u16::from_be_bytes([*high, *low]), tail[..len].to_vec()));
        rest = &tail[len..];
    }
    change(&mut extensions);
    let mut block = Vec::new();
    for (code, data) in &extensions {
        block.extend(code.to_be_bytes());
        block.extend(u16::try_from(data.len()).expect("fits").to_be_bytes());
        block.extend(data);
    }
    let mut new_body = legacy_version.to_be_bytes().to_vec();
    new_body.extend_from_slice(fixed);
    new_body.extend(u16::try_from(block.len()).expect("fits").to_be_bytes());
    new_body.extend(block);
    let mut out = vec![1];
    out.extend(&u32::try_from(new_body.len()).expect("fits").to_be_bytes()[1..]);
    out.extend(new_body);
    out
}

/// A ClientHello variant, and how each oracle and oxi-ssl's server answer
/// it (docs/research/tls13-oracle.md).
struct HelloVariant {
    name: &'static str,
    legacy_version: u16,
    change: fn(&mut Vec<(u16, Vec<u8>)>),
    oracle: Answer,
    oxi_ssl: Answer,
}

/// A well-formed `pre_shared_key` offer for a ticket no server knows.
fn psk_offer() -> (u16, Vec<u8>) {
    let mut offer = vec![0, 8, 0, 2, 1, 2, 0, 0, 0, 0, 0, 33, 32];
    offer.extend([0; 32]);
    (41, offer)
}

const HELLO_VARIANTS: [HelloVariant; 8] = [
    HelloVariant {
        name: "legacy_version 0x0301",
        legacy_version: 0x0301,
        change: |_| {},
        oracle: Answer::ServerHello,
        oxi_ssl: Answer::ServerHello,
    },
    HelloVariant {
        name: "legacy_version 0x0302",
        legacy_version: 0x0302,
        change: |_| {},
        oracle: Answer::ServerHello,
        oxi_ssl: Answer::ServerHello,
    },
    HelloVariant {
        name: "legacy_version 0x0304",
        legacy_version: 0x0304,
        change: |_| {},
        oracle: Answer::ServerHello,
        oxi_ssl: Answer::ServerHello,
    },
    HelloVariant {
        name: "pre_shared_key without psk_key_exchange_modes",
        legacy_version: 0x0303,
        change: |extensions| extensions.push(psk_offer()),
        oracle: Answer::Alert(AlertDescription::MissingExtension),
        oxi_ssl: Answer::Alert(AlertDescription::MissingExtension),
    },
    HelloVariant {
        name: "pre_shared_key with psk_key_exchange_modes",
        legacy_version: 0x0303,
        change: |extensions| {
            extensions.push((45, vec![1, 1]));
            extensions.push(psk_offer());
        },
        oracle: Answer::ServerHello,
        oxi_ssl: Answer::ServerHello,
    },
    HelloVariant {
        name: "early_data without pre_shared_key",
        legacy_version: 0x0303,
        change: |extensions| extensions.push((42, Vec::new())),
        oracle: Answer::ServerHello,
        oxi_ssl: Answer::ServerHello,
    },
    HelloVariant {
        name: "a host_name that is not UTF-8",
        legacy_version: 0x0303,
        change: |extensions| {
            extensions.retain(|(code, _)| *code != 0);
            extensions.insert(0, (0, vec![0, 5, 0, 0, 2, 0xff, 0xfe]));
        },
        oracle: Answer::ServerHello,
        oxi_ssl: Answer::Alert(AlertDescription::IllegalParameter),
    },
    HelloVariant {
        name: "one GREASE extension twice",
        legacy_version: 0x0303,
        change: |extensions| {
            extensions.insert(0, (0x0a0a, Vec::new()));
            extensions.insert(0, (0x0a0a, Vec::new()));
        },
        oracle: Answer::ServerHello,
        oxi_ssl: Answer::Alert(AlertDescription::IllegalParameter),
    },
];

/// Sends `s_server` a ClientHello variant in place of oxi-ssl's client's
/// own, and hands oxi-ssl's server the same bytes: the RFC 9846 rules on
/// legacy_version (§4.3.1), the PSK modes (§4.3.9), and early data
/// (§4.3.10), where both answer alike, and the two places oxi-ssl is
/// stricter than the oracles.
#[test]
fn s_server_and_oxi_ssl_answer_client_hello_variants() {
    let (found, _one_at_a_time) =
        found_oracles("s_server_and_oxi_ssl_answer_client_hello_variants");
    for oracle in &found {
        for variant in &HELLO_VARIANTS {
            let config = client_config(self_verifier(MATRIX_SCHEME))
                .groups(&[NamedGroup::X25519])
                .key_shares(&[NamedGroup::X25519])
                .build()
                .expect("config");
            let mut client =
                Connection::client(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng), now())
                    .expect("client");
            let hello = plaintext_messages(&client.take_output()).remove(0);
            let message = rewritten_hello(&hello, variant.legacy_version, variant.change);
            let mut wire = vec![22, 3, 1];
            wire.extend(
                u16::try_from(message.len())
                    .expect("one record")
                    .to_be_bytes(),
            );
            wire.extend(&message);

            let mut args = strings(&["-tls1_3"]);
            args.extend(server_identity(MATRIX_SCHEME));
            let server = start_server(oracle, &args);
            let mut tcp = connect(server.port);
            tcp.write_all(&wire).expect("ClientHello");
            let mut reply = Vec::new();
            let mut buffer = vec![0u8; 1 << 16];
            while answer(&reply).is_none() {
                let read = tcp.read(&mut buffer).expect("an answer");
                assert!(
                    read > 0,
                    "{}: {}: the oracle closed",
                    oracle.version,
                    variant.name
                );
                reply.extend_from_slice(&buffer[..read]);
            }
            drop(tcp);
            drop(server.finish());
            let oracle_answer = answer(&reply).expect("an answer");

            let config = server_config(self_certified(MATRIX_SCHEME))
                .build()
                .expect("server config");
            let mut server =
                Connection::server(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng));
            let oxi_answer = match server.receive(&wire, now()) {
                Ok(()) => answer(&server.take_output()).expect("an answer"),
                Err(error) => Answer::Alert(error.alert()),
            };
            eprintln!(
                "{}: {}: s_server {oracle_answer:?}, oxi-ssl {oxi_answer:?}",
                oracle.version, variant.name
            );
            assert_eq!(
                (oracle_answer, oxi_answer),
                (variant.oracle, variant.oxi_ssl),
                "{}: {}",
                oracle.version,
                variant.name
            );
        }
    }
}

/// A leaf that path validation refuses, and the error oxi-ssl's client
/// ends the handshake with.
const BAD_LEAVES: [(&str, oxi_ssl::tls::Error); 3] = [
    ("expired", oxi_ssl::tls::Error::CertificateExpired),
    ("wrong-host", oxi_ssl::tls::Error::BadCertificate),
    ("unknown-ca", oxi_ssl::tls::Error::UnknownCa),
];

/// The TLS error inside an `io::Error` from [`Stream`].
fn tls_error(error: &std::io::Error) -> Option<oxi_ssl::tls::Error> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<oxi_ssl::tls::Error>())
        .copied()
}

/// The certificate-chain refusals both ways: oxi-ssl's client refuses the
/// oracle's chain with the alert the oracle's own client sends for the same
/// chain, which the test also records.
#[test]
fn path_validation_failures_both_roles() {
    let (found, _one_at_a_time) = found_oracles("path_validation_failures_both_roles");
    for oracle in &found {
        for (name, error) in BAD_LEAVES {
            let leaf = |extension: &str| {
                path_str(&fixtures().join(format!("bad/{name}.{extension}"))).to_string()
            };
            // oxi-ssl's client against the oracle's server, then the
            // oracle's own client against the same server: both refuse the
            // chain, and both log the server's handshake secret alone.
            let mut args = strings(&["-tls1_3", "-www", "-groups", "X25519MLKEM768"]);
            args.extend(["-key".into(), leaf("key"), "-cert".into(), leaf("pem")]);
            let server = start_server_for(oracle, 2, &args);
            let lines = Arc::new(Lines::default());
            let config =
                ClientConfig::builder(Arc::new(PathVerifier::for_servers(store("chain/root.pem"))))
                    .server_name("localhost")
                    .key_log(lines.clone())
                    .build()
                    .expect("config");
            let refused = Stream::connect(Arc::new(config), connect(server.port))
                .err()
                .as_ref()
                .and_then(tls_error);
            let dir = scratch(oracle, "tls13_handshake_oracle");
            let keylog = dir.join(format!("refused-{name}.keylog"));
            let _ = std::fs::remove_file(&keylog);
            let mut client_args = verifying("chain/root.pem");
            client_args.extend(strings(&["-verify_hostname", "localhost", "-keylogfile"]));
            client_args.push(path_str(&keylog).into());
            let _ = start_client(oracle, server.port, &client_args).finish();
            let trace = server.finish();
            let labels = |lines: &[String]| -> Vec<String> {
                lines
                    .iter()
                    .map(|line| line.split(' ').next().unwrap_or("").to_string())
                    .collect()
            };
            assert_eq!(
                labels(&lines.lines()),
                labels(&oracle_keylog(&keylog)),
                "{}: {name}: the key log of a refused chain",
                oracle.version
            );
            assert_eq!(
                labels(&lines.lines()),
                ["SERVER_HANDSHAKE_TRAFFIC_SECRET"],
                "{}: {name}",
                oracle.version
            );
            let description = error.alert();
            assert_eq!(refused, Some(error), "{}: {name}", oracle.version);
            let seen = format!("({})", description.code());
            assert!(
                trace
                    .lines()
                    .any(|line| line.contains("description=") && line.contains(&seen)),
                "{}: {name}: the oracle traced alert {description:?}",
                oracle.version
            );

            // The oracle's client against oxi-ssl's server.
            let lines = Arc::new(Lines::default());
            let suite = CipherSuite::Aes128GcmSha256;
            let certified = CertifiedKey::new(
                certificates(&format!("bad/{name}.pem")),
                support::private_key(&format!("bad/{name}.key")),
            )
            .expect("certified");
            let config = server_config(certified)
                .cipher_suites(&[suite])
                .key_log(lines.clone())
                .build()
                .expect("config");
            let (listener, port) = listen();
            let mut args = verifying("chain/root.pem");
            args.extend(strings(&["-verify_hostname", "localhost"]));
            let client = start_client(oracle, port, &args);
            let mut tcp = accept(&listener);
            let mut connection =
                Connection::server(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng));
            let mut buffer = vec![0u8; 1 << 16];
            while !connection.has_output() {
                let read = tcp.read(&mut buffer).expect("ClientHello");
                assert!(read > 0, "the client closed");
                connection
                    .receive(&buffer[..read], now())
                    .expect("ClientHello");
            }
            tcp.write_all(&connection.take_output()).expect("flight");
            let mut answer = Vec::new();
            let _ = tcp.read_to_end(&mut answer);
            let (_, stderr) = client.finish();
            let secret = secret_of(&lines, "CLIENT_HANDSHAKE_TRAFFIC_SECRET");
            let alert = client_alert(&answer, suite, &secret).map(|(alert, _)| alert);
            eprintln!(
                "{}: {name}: s_client answers {alert:?}, oxi-ssl's client {description:?}; {}",
                oracle.version,
                stderr
                    .lines()
                    .find(|line| line.contains("verify error"))
                    .unwrap_or("")
            );
            assert_eq!(alert, Some(description), "{}: {name}", oracle.version);
        }
    }
}

/// The record a record probe sends with its header's version set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// The sender's own protected record: its Finished in the handshake,
    /// application data after it.
    Protected,
    /// A compatibility `change_cipher_spec`, in place of the sender's own
    /// in the handshake.
    ChangeCipherSpec,
    /// A fatal handshake_failure alert in the clear.
    ClearAlert,
    /// An empty Finished in the clear.
    ClearHandshake,
    /// A record of content type 24, which TLS 1.3 does not define.
    UnknownType,
}

/// When a record probe sends its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// As the first record: the ClientHello, or the ServerHello with the
    /// rest of its flight.
    First,
    /// In place of the sender's protected flight, or right after its
    /// ServerHello.
    Handshake,
    /// After the handshake.
    After,
}

/// Whom a record probe goes to.
#[derive(Clone, Copy)]
enum Target<'o> {
    Oracle(&'o Oracle),
    OxiSsl,
}

/// What a peer did with a record probe: the alert it sent, if any, and
/// whether it read the application data.
type ProbeAnswer = (Option<AlertDescription>, bool);

/// A record of `shape` in the clear under `version`.
fn clear_record(shape: Shape, version: [u8; 2]) -> Vec<u8> {
    let (kind, body): (u8, &[u8]) = match shape {
        Shape::ChangeCipherSpec => (20, &[1]),
        Shape::ClearAlert => (21, &[2, 40]),
        Shape::ClearHandshake => (22, &[20, 0, 0, 0]),
        Shape::UnknownType => (24, &[0]),
        Shape::Protected => unreachable!("a protected record is the sender's own"),
    };
    let mut record = vec![kind, version[0], version[1], 0];
    record.push(u8::try_from(body.len()).expect("short"));
    record.extend_from_slice(body);
    record
}

/// The suite and certificate of every record probe.
const PROBE_SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;
const PROBE_SCHEME: SignatureScheme = SignatureScheme::Ed25519;

fn probe_client() -> Connection {
    let config = client_config(self_verifier(PROBE_SCHEME))
        .cipher_suites(&[PROBE_SUITE])
        .groups(&[NamedGroup::X25519])
        .key_shares(&[NamedGroup::X25519])
        .build()
        .expect("config");
    Connection::client(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng), now()).expect("client")
}

fn probe_server() -> Connection {
    let config = server_config(self_certified(PROBE_SCHEME))
        .cipher_suites(&[PROBE_SUITE])
        .build()
        .expect("config");
    Connection::server(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng))
}

/// The arguments of either oracle side.
fn probe_args() -> Vec<String> {
    strings(&[
        "-tls1_3",
        "-groups",
        "x25519",
        "-ciphersuites",
        PROBE_SUITE.name(),
    ])
}

/// Sends a server a record of `shape` under `version` from oxi-ssl's
/// client, at `stage`; with `close` the client closes after it.
fn probe_to_server(
    target: Target<'_>,
    stage: Stage,
    shape: Shape,
    version: [u8; 2],
    close: bool,
) -> ProbeAnswer {
    let mut client = probe_client();
    let mut receiver = match target {
        Target::Oracle(oracle) => {
            let mut args = probe_args();
            args.extend(server_identity(PROBE_SCHEME));
            let server = start_server(oracle, &args);
            Receiver::Server(connect(server.port), server)
        }
        Target::OxiSsl => Receiver::OxiSsl(Box::new(probe_server())),
    };
    let hello = client.take_output();
    if stage == Stage::First {
        return receiver.answer(&mut client, &versioned(&hello, version), b"ping", close);
    }
    receiver.round(&mut client, &hello, |c| !c.is_handshaking());
    let flight = split_records(&client.take_output());
    assert_eq!(flight.len(), 2, "change_cipher_spec and Finished");
    let probe: Vec<u8> = match (stage, shape) {
        (Stage::First, _) => unreachable!("sent above"),
        (Stage::Handshake, Shape::Protected) => {
            [flight[0].clone(), versioned(&flight[1], version)].concat()
        }
        (Stage::Handshake, Shape::ChangeCipherSpec) => {
            [clear_record(shape, version), flight[1].clone()].concat()
        }
        (Stage::Handshake, _) => [flight[0].clone(), clear_record(shape, version)].concat(),
        (Stage::After, Shape::Protected) => {
            client.send(b"ping\n").expect("data");
            let data = split_records(&client.take_output());
            [flight.concat(), versioned(&data[0], version)].concat()
        }
        (Stage::After, _) => [flight.concat(), clear_record(shape, version)].concat(),
    };
    receiver.answer(&mut client, &probe, b"ping", close)
}

/// Sends a client a record of `shape` under `version` from oxi-ssl's
/// server, at `stage`; with `close` the server closes after it.
fn probe_to_client(
    target: Target<'_>,
    stage: Stage,
    shape: Shape,
    version: [u8; 2],
    close: bool,
) -> ProbeAnswer {
    let mut server = probe_server();
    let mut receiver = match target {
        Target::Oracle(oracle) => {
            let (listener, port) = listen();
            let client = start_client(oracle, port, &probe_args());
            Receiver::Client(accept(&listener), client)
        }
        Target::OxiSsl => Receiver::OxiSsl(Box::new(probe_client())),
    };
    receiver.round(&mut server, &[], Connection::has_output);
    let flight = split_records(&server.take_output());
    let first_protected = flight
        .iter()
        .position(|record| record[0] == 23)
        .expect("a protected record");
    let protected = flight[first_protected..].concat();
    let probe: Vec<u8> = match (stage, shape) {
        (Stage::First, _) => [versioned(&flight[0], version), flight[1..].concat()].concat(),
        (Stage::Handshake, Shape::Protected) => [
            flight[..first_protected].concat(),
            versioned(&flight[first_protected], version),
            flight[first_protected + 1..].concat(),
        ]
        .concat(),
        (Stage::Handshake, _) => {
            [flight[0].clone(), clear_record(shape, version), protected].concat()
        }
        (Stage::After, _) => {
            receiver.round(&mut server, &flight.concat(), |s| !s.is_handshaking());
            let mut out = server.take_output();
            if shape == Shape::Protected {
                server.send(b"pong\n").expect("data");
                let data = split_records(&server.take_output());
                out.extend(versioned(&data[0], version));
            } else {
                out.extend(clear_record(shape, version));
            }
            out
        }
    };
    receiver.answer(&mut server, &probe, b"pong", close)
}

/// What both oracles answer a record probe with, and oxi-ssl too but where
/// `oracle` says it differs (docs/research/tls13-oracle.md, "Record
/// versions"): once TLS 1.3 is settled, a record of a type the receiver
/// takes at that point must carry 0x0303, or it is refused with
/// decode_error before it is opened, and one of a type it does not take is
/// unexpected_message whatever its version. The first record may carry any
/// version starting with 3, and a peer whose first record carries another
/// does not speak TLS and gets no alert.
fn record_probe_answer(
    oracle: bool,
    to_server: bool,
    stage: Stage,
    shape: Shape,
    version: [u8; 2],
) -> ProbeAnswer {
    let right = version == [3, 3];
    let taken = if right {
        None
    } else {
        Some(AlertDescription::DecodeError)
    };
    match (stage, shape) {
        (Stage::First, _) => (None, false),
        (Stage::Handshake, Shape::Protected | Shape::ChangeCipherSpec) => (taken, false),
        // A server reads an alert in the clear during the handshake.
        (Stage::Handshake, Shape::ClearAlert) if to_server => (taken, false),
        (Stage::After, Shape::Protected) => (taken, right),
        // Both oracles' clients pass over a change_cipher_spec after the
        // handshake, which RFC 9846 §5 says to refuse, as oxi-ssl does.
        (Stage::After, Shape::ChangeCipherSpec) if oracle && !to_server => (taken, false),
        _ => (Some(AlertDescription::UnexpectedMessage), false),
    }
}

/// Every record probe, sent to both oracles and to oxi-ssl in memory, both
/// roles: a record of each content type under each version, as the first
/// record, during the handshake, and after it. Each answer must be the one
/// [`record_probe_answer`] gives.
#[test]
fn record_versions_and_types_both_roles() {
    let (found, _one_at_a_time) = found_oracles("record_versions_and_types_both_roles");
    let mut targets: Vec<Target<'_>> = found.iter().map(Target::Oracle).collect();
    targets.push(Target::OxiSsl);
    let shapes = [
        Shape::Protected,
        Shape::ChangeCipherSpec,
        Shape::ClearAlert,
        Shape::ClearHandshake,
        Shape::UnknownType,
    ];
    let versions = [[3, 3], [3, 1], [3, 0], [3, 4], [4, 3], [0xfe, 0xfd]];
    let mut cases = vec![
        (Stage::First, Shape::Protected, [3, 1]),
        (Stage::First, Shape::Protected, [4, 3]),
    ];
    for stage in [Stage::Handshake, Stage::After] {
        for shape in shapes {
            for version in versions {
                cases.push((stage, shape, version));
            }
        }
    }
    let mut differing = Vec::new();
    for target in targets {
        let (name, oracle) = match target {
            Target::Oracle(oracle) => (oracle.version.clone(), true),
            Target::OxiSsl => ("oxi-ssl".to_string(), false),
        };
        for to_server in [true, false] {
            for &(stage, shape, version) in &cases {
                let expected = record_probe_answer(oracle, to_server, stage, shape, version);
                let close = expected.0.is_none();
                let answer = if to_server {
                    probe_to_server(target, stage, shape, version, close)
                } else {
                    probe_to_client(target, stage, shape, version, close)
                };
                if answer != expected {
                    differing.push(format!(
                        "{name} to the {}: {stage:?} {shape:?} {:02x}{:02x}: {answer:?}, not {expected:?}",
                        if to_server { "server" } else { "client" },
                        version[0],
                        version[1]
                    ));
                }
            }
        }
        eprintln!("{name}: {} record probes", 2 * cases.len());
    }
    assert!(differing.is_empty(), "{differing:#?}");
}
