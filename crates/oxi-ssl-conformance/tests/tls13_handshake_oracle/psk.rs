//! TLS 1.3 external pre-shared keys between oxi-ssl and every oracle, both
//! roles: `s_client -psk` and `s_server -psk`, with a key exchange and
//! without one (`-allow_no_dhe_kex`), on a server with and without a
//! certificate, after a HelloRetryRequest, with a wrong key or an unknown
//! identity, and beside a ticket in the same ClientHello. The key logs
//! match on every handshake that completes.

use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::thread;

use oxi_ssl::tls::{
    AlertDescription, CipherSuite, ClientConfig, ClientConfigBuilder, Connection, Error,
    ExternalPsk, MemorySessionStore, NamedGroup, ProtocolVersion, ServerConfig,
    ServerConfigBuilder, SignatureScheme, Stream,
};
use oxi_ssl_conformance::Oracle;

use super::schemes::{self_certified, self_verifier};
use super::support::{
    Lines, accept, connect, feed, listen, oracle_keylog, path_str, same_keylog, scratch,
    start_client, start_server_for,
};
use super::{client_config, completed, found_oracles, handshake_done, server_identity, strings};

const IDENTITY: &str = "Client_identity";
const KEY: [u8; 16] = [0x5c; 16];
const WRONG_KEY: [u8; 16] = [0x5d; 16];
const SCHEME: SignatureScheme = SignatureScheme::EcdsaSecp256r1Sha256;
const REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";

fn hex_key(key: &[u8]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn psk(identity: &str, key: &[u8]) -> ExternalPsk {
    ExternalPsk::new(identity.as_bytes(), key).expect("a key")
}

/// What a connection settled.
#[derive(Debug)]
struct Facts {
    version: Option<ProtocolVersion>,
    suite: Option<CipherSuite>,
    resumed: bool,
    identity: Option<Vec<u8>>,
    group: Option<NamedGroup>,
    retried: bool,
    peer_certificates: usize,
}

fn facts(connection: &Connection) -> Facts {
    Facts {
        version: connection.protocol_version(),
        suite: connection.cipher_suite(),
        resumed: connection.is_resumed(),
        identity: connection.psk_identity().map(<[u8]>::to_vec),
        group: connection.group(),
        retried: connection.hello_retried(),
        peer_certificates: connection.peer_certificates().len(),
    }
}

impl Facts {
    /// An external-PSK handshake under `IDENTITY`, with a key exchange or
    /// not.
    fn assert_external(&self, dhe: bool, what: &str) {
        assert_eq!(self.version, Some(ProtocolVersion::Tls13), "{what}");
        assert!(self.resumed, "{what}: resumed");
        assert_eq!(
            self.identity.as_deref(),
            Some(IDENTITY.as_bytes()),
            "{what}"
        );
        assert_eq!(self.group.is_some(), dhe, "{what}: group {:?}", self.group);
        assert_eq!(self.suite.map(CipherSuite::hash_len), Some(32), "{what}");
        assert_eq!(self.peer_certificates, 0, "{what}: no certificate");
    }
}

/// The TLS error inside an I/O error from a [`Stream`].
fn tls_error(error: &io::Error) -> Error {
    *error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
        .unwrap_or_else(|| panic!("not a TLS error: {error}"))
}

/// One oxi-ssl client connection to `s_server -www` on `port`: the page,
/// then what the connection settled, or the TLS error.
fn fetch(port: u16, config: &Arc<ClientConfig>) -> Result<Facts, Error> {
    let mut stream =
        Stream::connect(Arc::clone(config), connect(port)).map_err(|err| tls_error(&err))?;
    handshake_done();
    stream.write_all(REQUEST).map_err(|err| tls_error(&err))?;
    let mut page = Vec::new();
    stream
        .read_to_end(&mut page)
        .map_err(|err| tls_error(&err))?;
    assert!(page.starts_with(b"HTTP/1.0 200 ok\r\n"), "the page");
    Ok(facts(stream.connection()))
}

/// `s_server -www` with `args` for `runs.len()` connections, each from a
/// client of `config` set up by its entry of `runs`; returns each
/// connection's outcome, and checks the key log of those that completed
/// against the server's.
fn against_s_server(
    oracle: &Oracle,
    dir: &Path,
    tag: &str,
    args: &[String],
    config: impl Fn() -> ClientConfigBuilder,
    runs: usize,
) -> Vec<Result<Facts, Error>> {
    let keylog = dir.join(format!("{tag}.server.keylog"));
    let _ = std::fs::remove_file(&keylog);
    let mut args = args.to_vec();
    args.extend([
        "-www".into(),
        "-keylogfile".into(),
        path_str(&keylog).into(),
    ]);
    let server = start_server_for(oracle, runs, &args);
    let lines = Arc::new(Lines::default());
    let store = Arc::new(MemorySessionStore::new(4));
    let config = Arc::new(
        config()
            .session_store(store)
            .key_log(lines.clone())
            .build()
            .expect("client config"),
    );
    let outcomes: Vec<_> = (0..runs).map(|_| fetch(server.port, &config)).collect();
    let output = server.finish();
    std::fs::write(dir.join(format!("{tag}.trace")), &output).expect("trace written");
    if outcomes.iter().all(Result::is_ok) {
        same_keylog(
            &lines.lines(),
            &oracle_keylog(&keylog),
            &format!("{} {tag}", oracle.version),
        );
    }
    outcomes
}

/// `-psk` and `-psk_identity` for an oracle.
fn psk_args(key: &[u8], identity: &str) -> Vec<String> {
    vec![
        "-psk".into(),
        hex_key(key),
        "-psk_identity".into(),
        identity.into(),
    ]
}

fn ours(identity: &str, key: &[u8]) -> ClientConfigBuilder {
    client_config(self_verifier(SCHEME)).psk(psk(identity, key))
}

/// The alert `outcome` names, for a handshake that failed.
fn refused(outcome: &Result<Facts, Error>) -> AlertDescription {
    match outcome {
        Ok(facts) => panic!("completed: {facts:?}"),
        Err(error) => error.alert(),
    }
}

#[test]
fn external_psks_as_client() {
    let test = "external_psks_as_client";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        let dir = scratch(oracle, "tls13_psk");
        let what = |tag: &str| format!("{} {tag}", oracle.version);
        let nocert = || {
            let mut args = strings(&["-nocert"]);
            args.extend(psk_args(&KEY, IDENTITY));
            args
        };
        let certified = || {
            let mut args = server_identity(SCHEME);
            args.extend(psk_args(&KEY, IDENTITY));
            args
        };
        let run = |tag: &str, args: Vec<String>, config: &dyn Fn() -> ClientConfigBuilder| {
            against_s_server(oracle, &dir, tag, &args, config, 1)
                .pop()
                .expect("one outcome")
        };
        // With a key exchange, from a client of both versions, on a server
        // with no certificate and on one with a certificate.
        for (tag, args) in [("dhe-nocert", nocert()), ("dhe-certified", certified())] {
            let facts = run(tag, args, &|| ours(IDENTITY, &KEY)).expect(tag);
            facts.assert_external(true, &what(tag));
        }
        // psk_ke only when the server prefers it.
        let mut args = nocert();
        args.extend(strings(&["-allow_no_dhe_kex", "-prefer_no_dhe_kex"]));
        let facts = run("no-dhe", args, &|| ours(IDENTITY, &KEY).psk_ke(true)).expect("no-dhe");
        facts.assert_external(false, &what("no-dhe"));
        let mut args = nocert();
        args.push("-allow_no_dhe_kex".into());
        let facts = run("allow-no-dhe", args, &|| ours(IDENTITY, &KEY).psk_ke(true));
        facts
            .expect("allow-no-dhe")
            .assert_external(true, &what("allow-no-dhe"));
        // A HelloRetryRequest for P-256, then the PSK again.
        let mut args = nocert();
        args.extend(strings(&["-groups", "P-256"]));
        let facts = run("hrr", args, &|| {
            ours(IDENTITY, &KEY)
                .groups(&[NamedGroup::X25519, NamedGroup::Secp256r1])
                .key_shares(&[NamedGroup::X25519])
        })
        .expect("hrr");
        facts.assert_external(true, &what("hrr"));
        assert!(facts.retried, "{}: retried", what("hrr"));
        // A wrong key fails its binder; an unknown identity does too on
        // 4.1.1's server without a certificate (3.5's answers
        // handshake_failure), and a server with one passes it over.
        for (tag, args) in [("wrong-nocert", nocert()), ("wrong-certified", certified())] {
            let outcome = run(tag, args, &|| ours(IDENTITY, &WRONG_KEY));
            assert_eq!(
                refused(&outcome),
                AlertDescription::DecryptError,
                "{}",
                what(tag)
            );
        }
        let outcome = run("unknown-nocert", nocert(), &|| ours("stranger", &KEY));
        let expected = match oracle.version.starts_with("OpenSSL 3.") {
            true => AlertDescription::HandshakeFailure,
            false => AlertDescription::DecryptError,
        };
        assert_eq!(refused(&outcome), expected, "{}", what("unknown-nocert"));
        let facts = run("unknown-certified", certified(), &|| ours("stranger", &KEY))
            .expect("a full handshake");
        assert!(!facts.resumed && facts.peer_certificates == 1, "{facts:?}");
        // The ticket from the first connection goes first in the second
        // ClientHello, the external key after it, and the server takes the
        // ticket.
        let mut outcomes = against_s_server(
            oracle,
            &dir,
            "mixed",
            &certified(),
            || ours(IDENTITY, &KEY),
            2,
        );
        let second = outcomes.pop().expect("two").expect("resumed");
        let first = outcomes.pop().expect("two").expect("the PSK");
        first.assert_external(true, &what("mixed first"));
        assert!(second.resumed && second.identity.is_none(), "{second:?}");
    }
    completed(&found, 8, test);
}

/// Serves one `s_client` connection with `config`; returns the server's
/// outcome and the client's stderr, and checks the key logs of a handshake
/// that completed.
fn against_s_client(
    oracle: &Oracle,
    dir: &Path,
    tag: &str,
    args: Vec<String>,
    config: &Arc<ServerConfig>,
    lines: &Arc<Lines>,
) -> (Result<Facts, Error>, String) {
    let keylog = dir.join(format!("{tag}.client.keylog"));
    let _ = std::fs::remove_file(&keylog);
    let (listener, port) = listen();
    let config = Arc::clone(config);
    let server = thread::spawn(move || {
        let tcp = accept(&listener);
        let mut stream = Stream::accept(config, tcp).map_err(|err| tls_error(&err))?;
        handshake_done();
        let mut ping = [0u8; 5];
        stream.read_exact(&mut ping).expect("ping");
        assert_eq!(&ping, b"ping\n");
        stream.write_all(b"pong\n").expect("pong");
        stream.close().expect("close_notify");
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        Ok(facts(stream.connection()))
    });
    let mut args = args;
    args.extend(strings(&["-ign_eof", "-keylogfile"]));
    args.push(path_str(&keylog).into());
    let before = lines.lines().len();
    let mut client = start_client(oracle, port, &args);
    let feeder = feed(client.stdin.take().expect("stdin"), b"ping\n".to_vec());
    let outcome = server.join().expect("server thread");
    feeder.join().expect("feeder");
    let (_, stderr) = client.finish();
    std::fs::write(dir.join(format!("{tag}.brief")), &stderr).expect("brief written");
    if outcome.is_ok() {
        same_keylog(
            &lines.lines()[before..],
            &oracle_keylog(&keylog),
            &format!("{} {tag}", oracle.version),
        );
    }
    (outcome, stderr)
}

fn server_of(builder: ServerConfigBuilder, lines: &Arc<Lines>) -> Arc<ServerConfig> {
    Arc::new(
        builder
            .psk(psk(IDENTITY, &KEY))
            .key_log(lines.clone())
            .build()
            .expect("server config"),
    )
}

#[test]
fn external_psks_as_server() {
    let test = "external_psks_as_server";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        let dir = scratch(oracle, "tls13_psk");
        let what = |tag: &str| format!("{} {tag}", oracle.version);
        let lines = Arc::new(Lines::default());
        let nocert = || ServerConfig::builder(Vec::new());
        let certified = || ServerConfig::builder(vec![self_certified(SCHEME)]);
        let s_client = |extra: &[&str], key: &[u8], identity: &str| {
            let mut args = psk_args(key, identity);
            args.extend(strings(extra));
            args
        };
        let serve = |tag: &str, config: Arc<ServerConfig>, args: Vec<String>| {
            against_s_client(oracle, &dir, tag, args, &config, &lines)
        };
        for (tag, builder) in [("dhe-nocert", nocert()), ("dhe-certified", certified())] {
            let (outcome, _) = serve(
                tag,
                server_of(builder, &lines),
                s_client(&[], &KEY, IDENTITY),
            );
            outcome.expect(tag).assert_external(true, &what(tag));
        }
        let config = server_of(nocert().psk_ke(true).prefer_psk_ke(true), &lines);
        let (outcome, _) = serve(
            "no-dhe",
            config,
            s_client(&["-allow_no_dhe_kex"], &KEY, IDENTITY),
        );
        outcome
            .expect("no-dhe")
            .assert_external(false, &what("no-dhe"));
        let config = server_of(nocert().groups(&[NamedGroup::Secp256r1]), &lines);
        let args = s_client(&["-groups", "X25519:P-256"], &KEY, IDENTITY);
        let facts = serve("hrr", config, args).0.expect("hrr");
        facts.assert_external(true, &what("hrr"));
        assert!(facts.retried, "{}: retried", what("hrr"));
        for (tag, builder, key, identity) in [
            ("wrong-nocert", nocert(), &WRONG_KEY, IDENTITY),
            ("wrong-certified", certified(), &WRONG_KEY, IDENTITY),
            ("unknown-nocert", nocert(), &KEY, "stranger"),
        ] {
            let (outcome, stderr) = serve(
                tag,
                server_of(builder, &lines),
                s_client(&[], key, identity),
            );
            assert_eq!(
                refused(&outcome),
                AlertDescription::DecryptError,
                "{}",
                what(tag)
            );
            assert!(
                stderr.contains("alert decrypt error"),
                "{}: {stderr}",
                what(tag)
            );
        }
        let config = server_of(certified(), &lines);
        let (outcome, _) = serve("unknown-certified", config, s_client(&[], &KEY, "stranger"));
        let facts = outcome.expect("a full handshake");
        assert!(!facts.resumed && facts.identity.is_none(), "{facts:?}");
        // s_client's session from the first connection, offered with the
        // external key: the server takes the ticket, the first identity.
        let session = dir.join("mixed.session");
        let _ = std::fs::remove_file(&session);
        let config = server_of(certified(), &lines);
        let first = s_client(&["-sess_out", path_str(&session)], &KEY, IDENTITY);
        let facts = serve("mixed-first", Arc::clone(&config), first)
            .0
            .expect("the PSK");
        facts.assert_external(true, &what("mixed-first"));
        let second = s_client(&["-sess_in", path_str(&session)], &KEY, IDENTITY);
        let facts = serve("mixed-second", config, second).0.expect("resumed");
        assert!(facts.resumed && facts.identity.is_none(), "{facts:?}");
    }
    completed(&found, 7, test);
}
