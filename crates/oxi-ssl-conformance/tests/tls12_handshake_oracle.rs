//! TLS 1.2 handshakes between oxi-ssl and every oracle, in both roles:
//! oxi-ssl's client against `openssl s_server`, and `openssl s_client`
//! against oxi-ssl's server.
//!
//! Every ECDHE suite of OpenSSL's DEFAULT list with ECDSA, Ed25519, and RSA
//! certificates; the extended master secret and encrypt-then-MAC on and
//! off; client authentication; a TLS 1.2-only and a TLS 1.3-capable peer
//! on each side, with the downgrade sentinel set and checked; a mebibyte
//! each way; and renegotiation refused both ways. Each session checks the
//! suite, group, and scheme the oracle reports and compares oxi-ssl's key
//! log (`CLIENT_RANDOM`) with the oracle's `-keylogfile` line for line.
//!
//! One oracle process runs at a time, on a loopback port, and is stopped by
//! its PID when its session ends. Each test skips, saying so, when no
//! oracle is present, and asserts how many handshakes it completed.

#![forbid(unsafe_code)]

#[path = "tls13_handshake_oracle/support.rs"]
mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl::pkey::dh;
use oxi_ssl::tls::{
    AlertDescription, CertificateVerifier, CertifiedKey, ClientAuth, ClientConfig,
    ClientConfigBuilder, Connection, Error, ExternalPsk, MemorySessionStore, NamedGroup,
    PathVerifier, ProtocolVersion, ServerConfig, ServerConfigBuilder, SignatureScheme, Stream,
    Tls12Authentication, Tls12CipherSuite, Tls12KeyExchange,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, oracles};

use support::{
    Lines, Receiver, Server, accept, brief, certificates, connect, feed, fixtures, listen, now,
    oracle_keylog, path_str, private_key, same_keylog, scratch, split_records, start_client,
    start_server, start_server_for, store, versioned,
};

/// Handshakes completed with an oracle since the running test started.
static HANDSHAKES: AtomicUsize = AtomicUsize::new(0);

fn handshake_done() {
    HANDSHAKES.fetch_add(1, Ordering::SeqCst);
}

/// Checks that the test completed `per_oracle` handshakes with each oracle.
fn completed(found: &[Oracle], per_oracle: usize, test: &str) {
    let done = HANDSHAKES.load(Ordering::SeqCst);
    eprintln!("{test}: {done} handshakes with {} oracles", found.len());
    assert_eq!(
        done,
        per_oracle * found.len(),
        "{test}: handshakes completed"
    );
}

fn found_oracles(test: &str) -> (Vec<Oracle>, std::sync::MutexGuard<'static, ()>) {
    let guard = support::one_at_a_time();
    HANDSHAKES.store(0, Ordering::SeqCst);
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
    }
    (found, guard)
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

/// A self-signed certificate fixture by name: `ecdsa_secp256r1_sha256`,
/// `ed25519`, `rsa_pss_rsae`, and so on.
#[derive(Clone, Copy, Debug)]
struct Fixture(&'static str);

const ECDSA: Fixture = Fixture("ecdsa_secp256r1_sha256");
const ECDSA_P384: Fixture = Fixture("ecdsa_secp384r1_sha384");
const ED25519: Fixture = Fixture("ed25519");
const ED448: Fixture = Fixture("ed448");
const RSA: Fixture = Fixture("rsa_pss_rsae");
const RSA_PSS: Fixture = Fixture("rsa_pss_pss");

impl Fixture {
    fn pem(self) -> String {
        path_str(&fixtures().join(format!("self/{}.pem", self.0))).to_string()
    }

    fn key(self) -> String {
        path_str(&fixtures().join(format!("self/{}.key", self.0))).to_string()
    }

    /// `-cert` and `-key` for an oracle.
    fn args(self) -> Vec<String> {
        vec!["-cert".into(), self.pem(), "-key".into(), self.key()]
    }

    fn certified(self) -> CertifiedKey {
        CertifiedKey::new(
            certificates(&format!("self/{}.pem", self.0)),
            private_key(&format!("self/{}.key", self.0)),
        )
        .expect("certified key")
    }

    fn trusted_server(self) -> Arc<dyn CertificateVerifier> {
        Arc::new(PathVerifier::for_servers(store(&format!(
            "self/{}.pem",
            self.0
        ))))
    }

    fn trusted_client(self) -> Arc<dyn CertificateVerifier> {
        Arc::new(PathVerifier::for_clients(store(&format!(
            "self/{}.pem",
            self.0
        ))))
    }
}

/// The certificates that authenticate a suite: ECDSA P-256, Ed25519, and
/// Ed448 for the ECDSA suites; RSA-2048 under rsaEncryption and under
/// RSASSA-PSS for ECDHE_RSA and DHE_RSA; rsaEncryption alone for RSA and
/// RSA_PSK key exchange, which decrypt; and for PSK, ECDHE_PSK, and
/// DHE_PSK, which present none, the ECDSA one oxi-ssl's server must still
/// be built with.
fn fixtures_for(suite: Tls12CipherSuite) -> &'static [Fixture] {
    match (suite.key_exchange(), suite.authentication()) {
        (_, Tls12Authentication::Ecdsa) => &[ECDSA, ED25519, ED448],
        (Tls12KeyExchange::Ecdhe | Tls12KeyExchange::Dhe, _) => &[RSA, RSA_PSS],
        (Tls12KeyExchange::Rsa | Tls12KeyExchange::RsaPsk, _) => &[RSA],
        _ => &[ECDSA],
    }
}

/// The pre-shared key of the PSK suites' sessions, under `s_client`'s
/// default identity.
const PSK_KEY: [u8; 16] = [0x5c; 16];
const PSK_IDENTITY: &[u8] = b"Client_identity";

fn psk() -> ExternalPsk {
    ExternalPsk::new(PSK_IDENTITY, &PSK_KEY).expect("a key")
}

/// `-psk` for an oracle.
fn psk_args() -> Vec<String> {
    let key: String = PSK_KEY.iter().map(|byte| format!("{byte:02x}")).collect();
    vec!["-psk".into(), key]
}

/// `-cipher` for an oracle: the suite, at security level 0 for the CCM_8
/// suites, whose 64-bit tag OpenSSL refuses at its default level 2
/// (openssl-ciphers(1), SSL_CTX_set_security_level(3)).
fn cipher_arg(suite: Tls12CipherSuite) -> Vec<String> {
    let name = suite.openssl_name();
    let value = if name.ends_with("CCM8") {
        format!("{name}:@SECLEVEL=0")
    } else {
        name.to_string()
    };
    vec!["-cipher".into(), value]
}

fn client_config(server: Fixture) -> ClientConfigBuilder {
    ClientConfig::builder(server.trusted_server()).server_name("localhost")
}

fn server_config(fixture: Fixture) -> ServerConfigBuilder {
    ServerConfig::builder(vec![fixture.certified()])
}

/// What `s_server -trace` printed about a TLS 1.2 handshake it served.
#[derive(Debug, Default)]
struct Traced12 {
    /// The ServerHello's suite, by its IANA name.
    suite: String,
    /// The ServerKeyExchange's group code point: its named curve, or the
    /// FFDHE group of its `dh_p`.
    group: Option<u16>,
    /// The named DH group of its `dh_p`, FFDHE or MODP.
    dh_group: Option<dh::Group>,
    /// The ServerKeyExchange's signature scheme.
    scheme: String,
    /// The ServerHello's extension types.
    extensions: Vec<u16>,
    /// The last eight bytes of ServerHello.random.
    random_tail: Vec<u8>,
}

fn traced12(output: &str) -> Traced12 {
    let Some(at) = output.find("ServerHello, Length=") else {
        return Traced12::default();
    };
    let server_hello = &output[at..];
    let end = server_hello
        .find("\nSent TLS Record")
        .unwrap_or(server_hello.len());
    let server_hello = &server_hello[..end];
    let suite = server_hello
        .lines()
        .find_map(|line| line.trim().strip_prefix("cipher_suite {"))
        .and_then(|rest| rest.split_whitespace().last())
        .unwrap_or_default()
        .to_string();
    let extensions = server_hello
        .lines()
        .filter_map(|line| line.trim().strip_prefix("extension_type="))
        .filter_map(|rest| {
            let code = rest.split('(').nth(1)?.split(')').next()?;
            code.parse().ok()
        })
        .collect();
    let random_tail = server_hello
        .lines()
        .find_map(|line| line.trim().strip_prefix("random_bytes (len=28): "))
        .and_then(|text| oxi_ssl_conformance::hex(text.trim()))
        .map(|bytes| bytes[bytes.len().saturating_sub(8)..].to_vec())
        .unwrap_or_default();
    let exchange = output
        .find("ServerKeyExchange, Length=")
        .map_or("", |at| &output[at..]);
    let named_curve = exchange
        .lines()
        .find_map(|line| line.trim().strip_prefix("named_curve: "))
        .and_then(|rest| rest.rsplit('(').next())
        .and_then(|code| code.trim_end_matches(')').parse().ok());
    let dh_p = exchange
        .lines()
        .find_map(|line| line.trim().strip_prefix("dh_p (len="))
        .and_then(|rest| rest.split(": ").nth(1))
        .and_then(|text| oxi_ssl_conformance::hex(text.trim()));
    let dh_group = dh_p.as_deref().and_then(dh_group_of);
    let group = named_curve.or_else(|| {
        dh_group
            .and_then(|group| NamedGroup::from_name(group.name()))
            .map(NamedGroup::code)
    });
    let scheme = exchange
        .lines()
        .find_map(|line| line.trim().strip_prefix("Signature Algorithm: "))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_default()
        .to_string();
    Traced12 {
        suite,
        group,
        dh_group,
        scheme,
        extensions,
        random_tail,
    }
}

/// The named group whose prime is `p` with generator 2, if any.
fn dh_group_of(p: &[u8]) -> Option<dh::Group> {
    dh::Params::new(p, &[2], None)
        .ok()
        .and_then(|params| params.group())
}

/// What one session with `s_server` found.
struct AsClient {
    connection: ConnectionFacts,
    traced: Traced12,
    output: String,
}

/// What a connection negotiated.
#[derive(Debug)]
struct ConnectionFacts {
    version: Option<ProtocolVersion>,
    suite: Option<Tls12CipherSuite>,
    group: Option<NamedGroup>,
    local_scheme: Option<SignatureScheme>,
    peer_scheme: Option<SignatureScheme>,
    extended_master_secret: bool,
    encrypt_then_mac: bool,
    requested_schemes: Option<Vec<u16>>,
    requested_types: Option<Vec<u8>>,
}

fn facts(connection: &Connection) -> ConnectionFacts {
    ConnectionFacts {
        version: connection.protocol_version(),
        suite: connection.tls12_cipher_suite(),
        group: connection.group(),
        local_scheme: connection.signature_scheme(),
        peer_scheme: connection.peer_signature_scheme(),
        extended_master_secret: connection.extended_master_secret(),
        encrypt_then_mac: connection.encrypt_then_mac(),
        requested_schemes: connection
            .requested_signature_schemes()
            .map(<[u16]>::to_vec),
        requested_types: connection.requested_certificate_types().map(<[u8]>::to_vec),
    }
}

/// The signature schemes of the CertificateRequest `s_server -trace`
/// printed, in its order, and its certificate types.
fn traced_request(trace: &str) -> (Vec<u16>, Vec<u8>) {
    let mut lines = trace
        .lines()
        .skip_while(|line| !line.contains("CertificateRequest, Length"));
    let _ = lines
        .by_ref()
        .find(|line| line.contains("certificate_types"));
    let types = lines
        .by_ref()
        .map_while(|line| {
            let (_, code) = line.trim().strip_suffix(')')?.rsplit_once('(')?;
            code.parse().ok()
        })
        .collect();
    let schemes = lines
        .map_while(|line| {
            let (_, hex) = line.trim().strip_suffix(')')?.rsplit_once("(0x")?;
            u16::from_str_radix(hex, 16).ok()
        })
        .collect();
    (schemes, types)
}

/// Runs `s_server` with `args`, `-trace`, and `-keylogfile`, connects an
/// oxi-ssl client built from `config`, lets `session` talk, and checks the
/// suite, group, scheme, and key log against what the server traced.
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
    let config = Arc::new(config.key_log(lines.clone()).build().expect("client"));
    let what = format!("{} {tag}", oracle.version);
    let mut stream = Stream::connect(config, connect(server.port))
        .unwrap_or_else(|err| panic!("{what}: handshake: {err}"));
    handshake_done();
    session(&mut stream, &mut server);
    let connection = facts(stream.connection());
    drop(stream);
    let output = server.finish();
    std::fs::write(dir.join(format!("{tag}.trace")), &output).expect("trace written");
    let traced = traced12(&output);
    if connection.version == Some(ProtocolVersion::Tls12) {
        assert_eq!(
            Some(traced.suite.as_str()),
            connection.suite.map(Tls12CipherSuite::name),
            "{what}: suite"
        );
        assert_eq!(
            traced.group,
            connection.group.map(NamedGroup::code),
            "{what}: group"
        );
        assert_eq!(
            Some(traced.scheme.as_str()).filter(|scheme| !scheme.is_empty()),
            connection.peer_scheme.map(SignatureScheme::name),
            "{what}: scheme"
        );
        assert_eq!(
            traced.extensions.contains(&23),
            connection.extended_master_secret,
            "{what}: extended_master_secret"
        );
        assert_eq!(
            traced.extensions.contains(&22),
            connection.encrypt_then_mac,
            "{what}: encrypt_then_mac"
        );
    }
    let (ours, our_rsa) = split_rsa(&lines.lines());
    let (theirs, their_rsa) = split_rsa(&oracle_keylog(&keylog));
    let logged = same_keylog(&ours, &theirs, &what);
    check_rsa_lines(&their_rsa, false, None, &what);
    let rsa_exchange = connection
        .suite
        .is_some_and(|suite| suite.key_exchange().uses_rsa_encryption());
    check_rsa_lines(&our_rsa, rsa_exchange, Some(&output), &what);
    if connection.version == Some(ProtocolVersion::Tls12) {
        assert_eq!(logged, 1, "{what}: one CLIENT_RANDOM line");
        assert!(ours[0].starts_with("CLIENT_RANDOM "));
    }
    AsClient {
        connection,
        traced,
        output,
    }
}

/// A key log's `CLIENT_RANDOM` lines, and its NSS `RSA` lines, which only
/// a client writes, for RSA and RSA_PSK key exchange.
fn split_rsa(lines: &[String]) -> (Vec<String>, Vec<String>) {
    lines
        .iter()
        .cloned()
        .partition(|line| !line.starts_with("RSA "))
}

/// Checks the client's `RSA` lines: one for a full handshake of RSA or
/// RSA_PSK key exchange, holding a 48-byte pre-master secret that starts
/// with the client's version, and none otherwise; and, when the server
/// traced the ClientKeyExchange, that the line's eight bytes start the
/// encryption it carried.
fn check_rsa_lines(rsa: &[String], expected: bool, trace: Option<&str>, what: &str) {
    if !expected {
        assert!(rsa.is_empty(), "{what}: {rsa:?}");
        return;
    }
    assert_eq!(rsa.len(), 1, "{what}: {rsa:?}");
    let fields: Vec<&str> = rsa[0].split(' ').collect();
    assert_eq!(fields.len(), 3, "{what}");
    assert_eq!(fields[1].len(), 16, "{what}: eight bytes");
    assert_eq!(fields[2].len(), 96, "{what}: 48 bytes");
    assert!(
        fields[2].starts_with("0303"),
        "{what}: the client's version"
    );
    if let Some(trace) = trace {
        let encrypted = trace
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("EncryptedPreMasterSecret (len=")
                    .and_then(|rest| rest.split(": ").nth(1))
            })
            .expect("a traced ClientKeyExchange");
        assert!(
            encrypted.to_lowercase().starts_with(fields[1]),
            "{what}: {encrypted} against {}",
            fields[1]
        );
    }
}

/// The request a `-www` server answers.
const REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";

/// Sends the request to a `-www` server and reads its page to the end.
fn get_page(stream: &mut Stream<TcpStream>, _: &mut Server) {
    page(stream);
}

fn page(stream: &mut Stream<TcpStream>) {
    stream.write_all(REQUEST).expect("request");
    let mut page = Vec::new();
    stream.read_to_end(&mut page).expect("page");
    assert!(page.starts_with(b"HTTP/1.0 200 ok\r\n"), "the page");
    assert!(stream.connection().peer_closed(), "close_notify");
    stream.close().expect("close_notify");
}

/// `s_server -www` for TLS 1.2 with `suite` and `fixture`, and the
/// pre-shared key for a PSK suite, with no certificate for PSK, ECDHE_PSK,
/// and DHE_PSK.
fn www12(suite: Tls12CipherSuite, fixture: Fixture) -> Vec<String> {
    let mut args = strings(&["-tls1_2", "-www"]);
    args.extend(cipher_arg(suite));
    let kx = suite.key_exchange();
    if kx.uses_psk() {
        args.extend(psk_args());
    }
    if certificateless(kx) {
        args.push("-nocert".into());
    } else {
        args.extend(fixture.args());
    }
    args
}

/// Whether the server presents no certificate in suites of `kx`.
fn certificateless(kx: Tls12KeyExchange) -> bool {
    matches!(
        kx,
        Tls12KeyExchange::Psk | Tls12KeyExchange::EcdhePsk | Tls12KeyExchange::DhePsk
    )
}

/// `-dhparam` with the parameters of `group`, written once into `dir` by
/// `openssl genpkey -genparam`: what an oracle's server takes for a DHE
/// suite in place of the group it would choose.
fn dhparam(oracle: &Oracle, dir: &Path, group: dh::Group) -> Vec<String> {
    let path = dir.join(format!("{}.dhparam.pem", group.name()));
    if !path.exists() {
        let status = oracle
            .command()
            .args(["genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt"])
            .arg(format!("group:{}", group.name()))
            .arg("-out")
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .status_in_time()
            .expect("genpkey runs");
        assert!(status.success(), "genpkey -genparam {}", group.name());
    }
    vec!["-dhparam".into(), path_str(&path).into()]
}

/// What one session with `s_client` found.
struct AsServer {
    connection: ConnectionFacts,
    stdout: Vec<u8>,
    stderr: String,
}

/// Serves one `s_client` connection with `config`, feeding `input` to the
/// client, and checks the suite, group, scheme, and key log against what
/// the client printed.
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
    let config = Arc::new(config.key_log(lines.clone()).build().expect("server"));
    let (listener, port) = listen();
    let what = format!("{} {tag}", oracle.version);
    let server_what = what.clone();
    let server = thread::spawn(move || {
        let tcp = accept(&listener);
        let mut stream = Stream::accept(config, tcp)
            .unwrap_or_else(|err| panic!("{server_what}: handshake: {err}"));
        handshake_done();
        session(&mut stream);
        facts(stream.connection())
    });
    let mut args = args;
    args.extend(["-keylogfile".into(), path_str(&keylog).into()]);
    let mut client = start_client(oracle, port, &args);
    let feeder = feed(client.stdin.take().expect("stdin"), input);
    let connection = server.join().expect("server thread");
    feeder.join().expect("feeder");
    let (stdout, stderr) = client.finish();
    std::fs::write(dir.join(format!("{tag}.brief")), &stderr).expect("brief written");
    let printed = brief(&stderr);
    let printed = |key: &str| printed.get(key).cloned();
    let certified = connection
        .suite
        .is_none_or(|suite| !certificateless(suite.key_exchange()));
    if certified {
        assert_eq!(
            printed("Verification").as_deref(),
            Some("OK"),
            "{what}: {stderr}"
        );
    } else {
        assert!(stderr.contains("No peer certificate"), "{what}: {stderr}");
    }
    if connection.version == Some(ProtocolVersion::Tls12) {
        assert_eq!(
            printed("Protocol version").as_deref(),
            Some("TLSv1.2"),
            "{what}"
        );
        assert_eq!(
            printed("Ciphersuite").as_deref(),
            connection.suite.map(Tls12CipherSuite::openssl_name),
            "{what}: suite"
        );
        assert_eq!(
            printed("Signature type").as_deref(),
            connection.local_scheme.map(SignatureScheme::name),
            "{what}: scheme"
        );
        let group = printed("Peer Temp Key").map(|key| temp_key_group(&key));
        assert_eq!(
            group.as_deref(),
            connection.group.map(NamedGroup::name),
            "{what}: group"
        );
    }
    let (ours, our_rsa) = split_rsa(&lines.lines());
    let (theirs, their_rsa) = split_rsa(&oracle_keylog(&keylog));
    let logged = same_keylog(&ours, &theirs, &what);
    check_rsa_lines(&our_rsa, false, None, &what);
    let rsa_exchange = connection
        .suite
        .is_some_and(|suite| suite.key_exchange().uses_rsa_encryption());
    check_rsa_lines(&their_rsa, rsa_exchange, None, &what);
    if connection.version == Some(ProtocolVersion::Tls12) {
        assert_eq!(logged, 1, "{what}: one CLIENT_RANDOM line");
    }
    AsServer {
        connection,
        stdout,
        stderr,
    }
}

/// The group of `s_client -brief`'s `Peer Temp Key`, such as `ECDH,
/// prime256v1, 256 bits` or `X25519, 253 bits`, by its IANA name.
fn temp_key_group(key: &str) -> String {
    let mut fields = key.split(", ");
    match fields.next().unwrap_or_default() {
        "ECDH" => match fields.next().unwrap_or_default() {
            "prime256v1" => "secp256r1".into(),
            other => other.into(),
        },
        "X25519" => "x25519".into(),
        "X448" => "x448".into(),
        // A finite-field key, by its size: oxi-ssl's server runs the FFDHE
        // groups alone.
        "DH" => format!(
            "ffdhe{}",
            fields.next().unwrap_or_default().trim_end_matches(" bits")
        ),
        other => other.into(),
    }
}

/// `s_client` options for TLS 1.2 that check the server's certificate
/// against `anchor`.
fn verifying12(anchor: Fixture) -> Vec<String> {
    vec![
        "-tls1_2".into(),
        "-ign_eof".into(),
        "-CAfile".into(),
        anchor.pem(),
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

const BOTH: &[ProtocolVersion] = &[ProtocolVersion::Tls13, ProtocolVersion::Tls12];
const TLS12: &[ProtocolVersion] = &[ProtocolVersion::Tls12];

#[test]
fn every_suite_with_each_certificate_both_roles() {
    let test = "every_suite_with_each_certificate_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let mut per_oracle = 0;
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        per_oracle = 0;
        for &suite in Tls12CipherSuite::ALL {
            for &fixture in fixtures_for(suite) {
                let tag = format!("{}-{}", suite.openssl_name(), fixture.0);
                let kx = suite.key_exchange();
                let uses_psk = kx.uses_psk();
                // A DHE suite's client offers TLS 1.2 alone, which lists its
                // FFDHE groups (RFC 7919 §3); the groups test runs the other.
                let versions = if kx.uses_dhe() { TLS12 } else { BOTH };
                let mut config = client_config(fixture)
                    .protocol_versions(versions)
                    .tls12_cipher_suites(&[suite]);
                if uses_psk {
                    config = config.psk(psk());
                }
                let mut args = www12(suite, fixture);
                // At security level 0, which CCM_8 needs, a server that
                // presents no certificate and does not know RFC 7919 (3.5)
                // picks the 1024-bit MODP group, which oxi-ssl refuses.
                let own_group =
                    kx == Tls12KeyExchange::DhePsk && suite.openssl_name().ends_with("CCM8");
                if own_group {
                    args.extend(dhparam(oracle, &dir, dh::Group::Ffdhe2048));
                }
                let run = as_client(oracle, &dir, &tag, args, config, get_page);
                if kx.uses_dhe() {
                    // 4.1.1 takes the client's first FFDHE group; 3.5 picks a
                    // MODP group as long as its key, or as strong as the
                    // suite without one.
                    if oracle.at_least(4, 0) || own_group {
                        assert_eq!(run.connection.group, Some(NamedGroup::Ffdhe2048), "{tag}");
                    } else {
                        assert_eq!(run.connection.group, None, "{tag}");
                        assert!(
                            matches!(
                                run.traced.dh_group,
                                Some(dh::Group::Modp2048 | dh::Group::Modp3072)
                            ),
                            "{tag}: {:?}",
                            run.traced.dh_group
                        );
                    }
                }
                assert_eq!(run.connection.suite, Some(suite), "{tag}");
                assert!(run.connection.extended_master_secret, "{tag}");
                assert_eq!(run.connection.encrypt_then_mac, suite.is_cbc(), "{tag}");

                let mut args = verifying12(fixture);
                args.extend(cipher_arg(suite));
                let mut config = server_config(fixture).tls12_cipher_suites(&[suite]);
                if uses_psk {
                    args.extend(psk_args());
                    config = config.psk(psk());
                }
                let served = as_server(
                    oracle,
                    &dir,
                    &tag,
                    args,
                    config,
                    b"ping\n".to_vec(),
                    ping_pong,
                );
                assert_eq!(served.connection.suite, Some(suite), "{tag}");
                assert_eq!(served.stdout, b"pong\n", "{tag}");
                per_oracle += 2;
            }
        }
        eprintln!("{}: {per_oracle} handshakes, every suite", oracle.version);
    }
    completed(&found, per_oracle, test);
}

/// The FFDHE groups of RFC 7919 in DHE suites, both roles, and the groups
/// a server picks when the client lists none or none in common.
#[test]
fn dhe_groups_both_roles() {
    let test = "dhe_groups_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let groups = [
        NamedGroup::Ffdhe2048,
        NamedGroup::Ffdhe3072,
        NamedGroup::Ffdhe4096,
        NamedGroup::Ffdhe6144,
        NamedGroup::Ffdhe8192,
    ];
    let all = "ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192";
    let suite = Tls12CipherSuite::DheRsaAes128GcmSha256;
    // 3.5's server takes one handshake more than 4.1.1's, which refuses.
    let mut expected = 0;
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        for group in groups {
            let tag = format!("dhe-{}", group.name());
            let dh_group = dh::Group::from_name(group.name()).expect("an FFDHE group");
            // oxi-ssl's client lists `group` alone: 4.1.1's server takes it
            // from the ClientHello; 3.5's, which does not know RFC 7919,
            // from -dhparam.
            let mut args = www12(suite, RSA);
            if oracle.at_least(4, 0) {
                args.extend(strings(&["-groups", all]));
            } else {
                args.extend(dhparam(oracle, &dir, dh_group));
            }
            let config = client_config(RSA)
                .protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .groups(&[group]);
            let run = as_client(oracle, &dir, &tag, args, config, get_page);
            assert_eq!(run.connection.group, Some(group), "{tag}");
            assert_eq!(run.traced.dh_group, Some(dh_group), "{tag}");

            // oxi-ssl's server takes `group` alone; s_client lists it alone.
            let mut args = verifying12(RSA);
            args.extend(cipher_arg(suite));
            args.extend(strings(&["-groups", group.name()]));
            let config = server_config(RSA)
                .tls12_cipher_suites(&[suite])
                .groups(&[group]);
            let served = as_server(
                oracle,
                &dir,
                &tag,
                args,
                config,
                b"ping
"
                .to_vec(),
                ping_pong,
            );
            assert_eq!(served.connection.group, Some(group), "{tag}");
            expected += 2;
        }

        // A client of both versions lists ffdhe2048 and ffdhe3072, as
        // 4.1.1's does: 4.1.1's server picks ffdhe2048, and 3.5's, which
        // does not know RFC 7919, a MODP group as long as its RSA key,
        // which oxi-ssl's client takes.
        let config = client_config(RSA)
            .protocol_versions(BOTH)
            .tls12_cipher_suites(&[suite]);
        let run = as_client(
            oracle,
            &dir,
            "dhe-both-versions",
            www12(suite, RSA),
            config,
            get_page,
        );
        let (named, dh_group) = if oracle.at_least(4, 0) {
            (Some(NamedGroup::Ffdhe2048), dh::Group::Ffdhe2048)
        } else {
            (None, dh::Group::Modp2048)
        };
        assert_eq!(run.connection.group, named, "dhe-both-versions");
        assert_eq!(run.traced.dh_group, Some(dh_group), "dhe-both-versions");
        expected += 1;

        // No FFDHE group in common (RFC 7919 §4). 4.1.1's s_client lists
        // ffdhe4096 alone to oxi-ssl's server of ffdhe2048 and ffdhe3072,
        // with DHE suites alone: no suite, handshake_failure. 3.5's lists no
        // group at all in a ClientHello of TLS 1.2 with no ECDHE suite, so
        // the server picks its first, ffdhe2048.
        let mut args = verifying12(RSA);
        args.extend(cipher_arg(suite));
        args.extend(strings(&["-groups", "ffdhe4096"]));
        let config = server_config(RSA).tls12_cipher_suites(&[suite]);
        if oracle.at_least(4, 0) {
            let config = Arc::new(config.build().expect("server config"));
            let (listener, port) = listen();
            let server = thread::spawn(move || {
                let tcp = accept(&listener);
                Stream::accept(config, tcp)
                    .err()
                    .and_then(|err| tls_error(&err))
            });
            let client = start_client(oracle, port, &args);
            let refused = server.join().expect("server thread");
            let (_, stderr) = client.finish();
            assert_eq!(refused, Some(Error::NoCommonGroup), "{stderr}");
            assert!(stderr.contains("handshake failure"), "{stderr}");
        } else {
            let served = as_server(
                oracle,
                &dir,
                "dhe-4096-unlisted",
                args,
                config,
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert_eq!(served.connection.group, Some(NamedGroup::Ffdhe2048));
            expected += 1;
        }

        // oxi-ssl's client lists ffdhe4096 alone: 4.1.1's server of
        // ffdhe2048 and ffdhe3072 refuses with handshake_failure; 3.5's
        // picks MODP 2048, which the client takes.
        let config = client_config(RSA)
            .protocol_versions(TLS12)
            .tls12_cipher_suites(&[suite])
            .groups(&[NamedGroup::Ffdhe4096]);
        if oracle.at_least(4, 0) {
            let server = start_server(oracle, &www12(suite, RSA));
            let config = Arc::new(config.build().expect("client config"));
            let refused = Stream::connect(config, connect(server.port))
                .err()
                .and_then(|err| tls_error(&err));
            let _ = server.finish();
            assert_eq!(
                refused,
                Some(Error::PeerAlert(AlertDescription::HandshakeFailure))
            );
        } else {
            let run = as_client(
                oracle,
                &dir,
                "dhe-4096-modp",
                www12(suite, RSA),
                config,
                get_page,
            );
            assert_eq!(run.traced.dh_group, Some(dh::Group::Modp2048));
            expected += 1;
        }
    }
    let done = HANDSHAKES.load(Ordering::SeqCst);
    eprintln!("{test}: {done} handshakes with {} oracles", found.len());
    assert_eq!(done, expected, "{test}: handshakes completed");
}

/// Every TLS 1.2 group, as the oracle's client and server choose it.
#[test]
fn every_group_both_roles() {
    let test = "every_group_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let groups = [
        NamedGroup::X25519,
        NamedGroup::X448,
        NamedGroup::Secp256r1,
        NamedGroup::Secp384r1,
        NamedGroup::Secp521r1,
    ];
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        for group in groups {
            let suite = Tls12CipherSuite::EcdheRsaAes128GcmSha256;
            let mut args = www12(suite, RSA);
            args.extend(["-groups".into(), group.name().into()]);
            let run = as_client(
                oracle,
                &dir,
                &format!("group-{}", group.name()),
                args,
                client_config(RSA).protocol_versions(TLS12),
                get_page,
            );
            assert_eq!(run.connection.group, Some(group));
            let mut args = verifying12(RSA);
            args.extend(["-groups".into(), group.name().into()]);
            let served = as_server(
                oracle,
                &dir,
                &format!("group-{}", group.name()),
                args,
                server_config(RSA),
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert_eq!(served.connection.group, Some(group));
        }
    }
    completed(&found, 2 * groups.len(), test);
}

#[test]
fn extended_master_secret_and_encrypt_then_mac_on_and_off_both_roles() {
    let test = "extended_master_secret_and_encrypt_then_mac_on_and_off_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let suite = Tls12CipherSuite::EcdheEcdsaAes128CbcSha256;
    // (oracle flags, oxi-ssl's EMS, oxi-ssl's ETM)
    let cases: [(&[&str], bool, bool); 6] = [
        (&[], true, true),
        (&["-no_ems"], true, true),
        (&["-no_etm"], true, true),
        (&[], false, true),
        (&[], true, false),
        (&["-no_ems", "-no_etm"], false, false),
    ];
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        for (index, (flags, ems, etm)) in cases.iter().enumerate() {
            let expect_ems = *ems && !flags.contains(&"-no_ems");
            let expect_etm = *etm && !flags.contains(&"-no_etm");
            let mut args = www12(suite, ECDSA);
            args.extend(strings(flags));
            let config = client_config(ECDSA)
                .protocol_versions(TLS12)
                .extended_master_secret(*ems)
                .encrypt_then_mac(*etm);
            let run = as_client(
                oracle,
                &dir,
                &format!("ems-etm-{index}"),
                args,
                config,
                get_page,
            );
            assert_eq!(
                (
                    run.connection.extended_master_secret,
                    run.connection.encrypt_then_mac
                ),
                (expect_ems, expect_etm),
                "{} client {flags:?} {ems} {etm}",
                oracle.version
            );
            let mut args = verifying12(ECDSA);
            args.extend(["-cipher".into(), suite.openssl_name().into()]);
            args.extend(strings(flags));
            let config = server_config(ECDSA)
                .extended_master_secret(*ems)
                .encrypt_then_mac(*etm);
            let served = as_server(
                oracle,
                &dir,
                &format!("ems-etm-{index}"),
                args,
                config,
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert_eq!(
                (
                    served.connection.extended_master_secret,
                    served.connection.encrypt_then_mac
                ),
                (expect_ems, expect_etm),
                "{} server {flags:?} {ems} {etm}",
                oracle.version
            );
        }
    }
    completed(&found, 2 * cases.len(), test);
}

#[test]
fn client_authentication_both_roles() {
    let test = "client_authentication_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let clients = [ECDSA_P384, ED25519, RSA];
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        for client in clients {
            let tag = format!("client-auth-{}", client.0);
            let mut args = strings(&["-tls1_2", "-www", "-Verify", "1", "-CAfile"]);
            args.push(client.pem());
            args.extend(ECDSA.args());
            let config = client_config(ECDSA)
                .protocol_versions(TLS12)
                .client_certificate(client.certified());
            let run = as_client(oracle, &dir, &tag, args, config, get_page);
            assert!(run.connection.local_scheme.is_some(), "{tag}");
            assert!(run.output.contains("CertificateVerify"), "{tag}");
            let (schemes, types) = traced_request(&run.output);
            assert!(schemes.len() > 10, "{tag}: {schemes:?}");
            assert_eq!(types, [1, 2, 64], "{tag}: rsa_sign, dss_sign, ecdsa_sign");
            assert_eq!(run.connection.requested_schemes, Some(schemes), "{tag}");
            assert_eq!(run.connection.requested_types, Some(types), "{tag}");

            let mut args = verifying12(ECDSA);
            args.extend(client.args());
            let config =
                server_config(ECDSA).client_auth(ClientAuth::Required(client.trusted_client()));
            let served = as_server(
                oracle,
                &dir,
                &tag,
                args,
                config,
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert!(served.connection.peer_scheme.is_some(), "{tag}");
        }
        // RSA, RSA_PSK, and DHE key exchange ask for a certificate too, as
        // OpenSSL's server does; PSK, ECDHE_PSK, and DHE_PSK do not.
        for suite in CERTIFIED_CLIENT_SUITES {
            // A client that offers DHE suites alone lists its FFDHE groups
            // and no ECDHE group (RFC 8422 §4), and OpenSSL's server then
            // refuses an ECDSA client certificate with illegal_parameter,
            // its curve not listed; OpenSSL's own client fails the same
            // way. The DHE suite's client presents an RSA certificate.
            let client = if suite.key_exchange().uses_dhe() {
                RSA
            } else {
                ECDSA_P384
            };
            let tag = format!("client-auth-{}", suite.openssl_name());
            let uses_psk = suite.key_exchange().uses_psk();
            let mut args = www12(suite, RSA);
            args.extend(strings(&["-Verify", "1", "-CAfile"]));
            args.push(client.pem());
            let mut config = client_config(RSA)
                .protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .client_certificate(client.certified());
            if uses_psk {
                config = config.psk(psk());
            }
            let run = as_client(oracle, &dir, &tag, args, config, get_page);
            assert!(run.connection.local_scheme.is_some(), "{tag}");

            let mut args = verifying12(RSA);
            args.extend(cipher_arg(suite));
            args.extend(client.args());
            let mut config = server_config(RSA)
                .tls12_cipher_suites(&[suite])
                .client_auth(ClientAuth::Required(client.trusted_client()));
            if uses_psk {
                args.extend(psk_args());
                config = config.psk(psk());
            }
            let served = as_server(
                oracle,
                &dir,
                &tag,
                args,
                config,
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert!(served.connection.peer_scheme.is_some(), "{tag}");
        }
        // A required certificate the client does not send: handshake_failure.
        let (listener, port) = listen();
        let config = Arc::new(
            server_config(ECDSA)
                .client_auth(ClientAuth::Required(ECDSA.trusted_client()))
                .build()
                .expect("server"),
        );
        let server = thread::spawn(move || Stream::accept(config, accept(&listener)).err());
        let mut client = start_client(oracle, port, &verifying12(ECDSA));
        let feeder = feed(client.stdin.take().expect("stdin"), Vec::new());
        let error = server.join().expect("server thread").expect("refused");
        feeder.join().expect("feeder");
        let (_, stderr) = client.finish();
        assert_eq!(tls_error(&error), Some(Error::NoCertificate));
        assert!(
            stderr.contains("alert handshake failure"),
            "{}: {stderr}",
            oracle.version
        );
    }
    completed(
        &found,
        2 * clients.len() + 2 * CERTIFIED_CLIENT_SUITES.len(),
        test,
    );
}

/// The suites of RSA, RSA_PSK, and DHE key exchange whose servers ask for
/// a client certificate in `client_authentication_both_roles`.
const CERTIFIED_CLIENT_SUITES: [Tls12CipherSuite; 3] = [
    Tls12CipherSuite::RsaAes128GcmSha256,
    Tls12CipherSuite::RsaPskAes256CbcSha384,
    Tls12CipherSuite::DheRsaAes256GcmSha384,
];

/// The TLS error inside an `io::Error` from [`Stream`].
fn tls_error(error: &std::io::Error) -> Option<Error> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
        .copied()
}

/// Removes `supported_versions` from the ClientHello that starts `bytes`,
/// as an attacker who wants TLS 1.2 would, and fixes the lengths.
fn strip_supported_versions(bytes: &[u8]) -> Vec<u8> {
    let message = &bytes[5..5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]))];
    let body = &message[4..];
    let mut at = 2 + 32;
    at += 1 + usize::from(body[at]);
    at += 2 + usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 1 + usize::from(body[at]);
    let head = &body[..at];
    let block = &body[at + 2..];
    let mut kept = Vec::new();
    let mut rest = block;
    while rest.len() >= 4 {
        let code = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if code != 43 {
            kept.extend_from_slice(&rest[..4 + len]);
        }
        rest = &rest[4 + len..];
    }
    let mut new_body = head.to_vec();
    new_body.extend((kept.len() as u16).to_be_bytes());
    new_body.extend(kept);
    let mut new_message = vec![1];
    new_message.extend(&(new_body.len() as u32).to_be_bytes()[1..]);
    new_message.extend(new_body);
    let mut out = bytes[..3].to_vec();
    out.extend((new_message.len() as u16).to_be_bytes());
    out.extend(new_message);
    out.extend_from_slice(&bytes[5 + message.len()..]);
    out
}

/// Reads from `tcp` until `connection` has an error or `done` says so,
/// giving up after a while.
fn drive(
    connection: &mut Connection,
    tcp: &mut TcpStream,
    done: impl Fn(&Connection) -> bool,
) -> Option<Error> {
    let start = Instant::now();
    let mut buf = vec![0u8; 1 << 16];
    tcp.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    while start.elapsed() < Duration::from_secs(20) && !done(connection) {
        let output = connection.take_output();
        if !output.is_empty() {
            let _ = tcp.write_all(&output);
        }
        match tcp.read(&mut buf) {
            Ok(0) => break,
            Ok(len) => {
                if let Err(error) = connection.receive(&buf[..len], now()) {
                    let _ = tcp.write_all(&connection.take_output());
                    return Some(error);
                }
            }
            Err(_) => {}
        }
    }
    connection.error()
}

#[test]
fn versions_and_downgrade_protection_both_roles() {
    let test = "versions_and_downgrade_protection_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        // A client of TLS 1.3 and 1.2 against a server of TLS 1.2: no
        // sentinel, TLS 1.2.
        let mut args = strings(&["-tls1_2", "-www"]);
        args.extend(ECDSA.args());
        let run = as_client(
            oracle,
            &dir,
            "versions-12",
            args,
            client_config(ECDSA),
            get_page,
        );
        assert_eq!(run.connection.version, Some(ProtocolVersion::Tls12));
        assert_ne!(run.traced.random_tail, b"DOWNGRD\x01");
        // A client of TLS 1.2 against a server of TLS 1.3: the sentinel,
        // which a client of TLS 1.2 alone takes.
        let mut args = strings(&["-www"]);
        args.extend(ECDSA.args());
        let config = client_config(ECDSA).protocol_versions(TLS12);
        let run = as_client(oracle, &dir, "versions-13-12", args, config, get_page);
        assert_eq!(run.connection.version, Some(ProtocolVersion::Tls12));
        assert_eq!(run.traced.random_tail, b"DOWNGRD\x01");
        // Both of TLS 1.3: TLS 1.3.
        let mut args = strings(&["-www"]);
        args.extend(ECDSA.args());
        let run = as_client(
            oracle,
            &dir,
            "versions-13",
            args,
            client_config(ECDSA),
            get_page,
        );
        assert_eq!(run.connection.version, Some(ProtocolVersion::Tls13));

        // s_client of TLS 1.2 against oxi-ssl's server of both.
        let served = as_server(
            oracle,
            &dir,
            "versions-12-13",
            verifying12(ECDSA),
            server_config(ECDSA),
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert_eq!(served.connection.version, Some(ProtocolVersion::Tls12));
        // s_client of both against oxi-ssl's server of TLS 1.2.
        let mut args = verifying12(ECDSA);
        args[0] = "-no_ssl3".into();
        let served = as_server(
            oracle,
            &dir,
            "versions-13-12s",
            args,
            server_config(ECDSA).protocol_versions(TLS12),
            b"ping\n".to_vec(),
            ping_pong,
        );
        assert_eq!(served.connection.version, Some(ProtocolVersion::Tls12));
        assert!(served.stderr.contains("TLSv1.2"));

        // An attacker strips supported_versions from oxi-ssl's ClientHello:
        // `s_server` answers TLS 1.2 with the sentinel, and oxi-ssl's
        // client refuses it.
        let mut args = strings(&["-www"]);
        args.extend(ECDSA.args());
        let server = start_server(oracle, &args);
        let config = Arc::new(client_config(ECDSA).build().expect("client"));
        let mut client =
            Connection::client(config, Box::new(oxi_ssl::rand::SystemRng), now()).expect("client");
        let mut tcp = connect(server.port);
        let hello = strip_supported_versions(&client.take_output());
        tcp.write_all(&hello).expect("stripped ClientHello");
        let error = drive(&mut client, &mut tcp, |c| !c.is_handshaking());
        assert_eq!(error, Some(Error::Downgrade), "{}", oracle.version);
        drop(tcp);
        let output = server.finish();
        assert!(
            output.contains("illegal parameter"),
            "{}: the oracle read illegal_parameter",
            oracle.version
        );

        // An attacker strips supported_versions from `s_client`'s
        // ClientHello: oxi-ssl's server answers TLS 1.2 with the sentinel,
        // and `s_client` refuses it.
        let (listener, port) = listen();
        let config = Arc::new(server_config(ECDSA).build().expect("server"));
        let mut client = start_client(oracle, port, &strings(&["-ign_eof"]));
        let feeder = feed(client.stdin.take().expect("stdin"), Vec::new());
        let mut tcp = accept(&listener);
        let mut server = Connection::server(config, Box::new(oxi_ssl::rand::SystemRng));
        let mut first = vec![0u8; 5];
        tcp.read_exact(&mut first).expect("record header");
        let len = usize::from(u16::from_be_bytes([first[3], first[4]]));
        first.resize(5 + len, 0);
        tcp.read_exact(&mut first[5..]).expect("ClientHello");
        server
            .receive(&strip_supported_versions(&first), now())
            .expect("a TLS 1.2 answer");
        let answer = server.take_output();
        assert_eq!(answer[5 + 4 + 2 + 24..5 + 4 + 2 + 32], *b"DOWNGRD\x01");
        tcp.write_all(&answer).expect("the TLS 1.2 flight");
        let error = drive(&mut server, &mut tcp, |s| !s.is_handshaking());
        drop(tcp);
        feeder.join().expect("feeder");
        let (_, stderr) = client.finish();
        assert_eq!(
            error,
            Some(Error::PeerAlert(AlertDescription::IllegalParameter)),
            "{}: {stderr}",
            oracle.version
        );
        std::fs::write(dir.join("downgrade.s_client.err"), &stderr).expect("written");
    }
    completed(&found, 5, test);
}

/// oxi-ssl's server with a pre-shared key and no certificate, as
/// `s_server -nocert -psk` runs, serves `s_client -psk -tls1_2` a PSK
/// suite. A client of both versions gets TLS 1.3 with the key
/// (tls13_handshake_oracle/psk.rs).
#[test]
fn a_server_without_a_certificate_serves_the_psk_suites() {
    let test = "a_server_without_a_certificate_serves_the_psk_suites";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        let tag = "nocert-tls12";
        let mut args = strings(&["-ign_eof", "-tls1_2"]);
        args.extend(psk_args());
        let config = ServerConfig::builder(Vec::new()).psk(psk());
        let served = as_server(
            oracle,
            &dir,
            tag,
            args,
            config,
            b"ping\n".to_vec(),
            ping_pong,
        );
        let suite = served.connection.suite.expect("a TLS 1.2 suite");
        assert!(suite.key_exchange().uses_psk(), "{tag}: {suite:?}");
        assert_eq!(
            served.connection.version,
            Some(ProtocolVersion::Tls12),
            "{tag}"
        );
        assert_eq!(served.stdout, b"pong\n", "{tag}");
        eprintln!("{} {tag}: {}", oracle.version, suite.openssl_name());
    }
    completed(&found, 1, test);
}

/// Both oracles' servers, given `-servername` and a client name they do
/// not know, warn with unrecognized_name before the ServerHello of a TLS
/// 1.2 handshake (none in TLS 1.3), and OpenSSL's client goes on (RFC 6066
/// §3). oxi-ssl's client goes on too, whether it offered TLS 1.2 alone or
/// both versions.
#[test]
fn an_unknown_server_name_warning_is_passed_over() {
    let test = "an_unknown_server_name_warning_is_passed_over";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        for (tag, versions, server_version) in [
            ("unknown-name-tls12", TLS12, None),
            ("unknown-name-both", BOTH, Some("-tls1_2")),
        ] {
            let mut args = strings(&["-www", "-servername", "localhost"]);
            args.extend(server_version.map(String::from));
            args.extend(RSA.args());
            args.extend(["-cert2".into(), ECDSA.pem(), "-key2".into(), ECDSA.key()]);
            let verifier = PathVerifier::for_servers_without_identity_check(store(&format!(
                "self/{}.pem",
                RSA.0
            )));
            let config = ClientConfig::builder(Arc::new(verifier))
                .server_name("unknown.example")
                .protocol_versions(versions);
            let run = as_client(oracle, &dir, tag, args, config, get_page);
            assert_eq!(
                run.connection.version,
                Some(ProtocolVersion::Tls12),
                "{tag}"
            );
            assert!(
                run.output
                    .contains("Level=warning(1), description=unrecognized name(112)"),
                "{} {tag}: the oracle warned",
                oracle.version
            );
        }
    }
    completed(&found, 2, test);
}

/// With no suites set, oxi-ssl's client offers ChaCha20-Poly1305 first,
/// which the oracle's server takes, as it follows the client's order; and
/// oxi-ssl's server picks ChaCha20-Poly1305 over the AES-256-GCM a default
/// `s_client` lists first, as it follows its own order
/// (`tls12-oracle.md`, where oxi-ssl differs).
#[test]
fn default_suites_put_chacha20_poly1305_first_both_roles() {
    let test = "default_suites_put_chacha20_poly1305_first_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let cases = [
        (RSA, Tls12CipherSuite::EcdheRsaChaCha20Poly1305),
        (ECDSA, Tls12CipherSuite::EcdheEcdsaChaCha20Poly1305),
    ];
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        for (fixture, chacha) in cases {
            let tag = format!("default-suites-{}", fixture.0);
            let mut args = strings(&["-tls1_2", "-www"]);
            args.extend(fixture.args());
            let config = client_config(fixture).protocol_versions(TLS12);
            let run = as_client(oracle, &dir, &tag, args, config, get_page);
            assert_eq!(run.connection.suite, Some(chacha), "{tag}");
            assert_eq!(run.traced.suite, chacha.name(), "{tag}");

            let served = as_server(
                oracle,
                &dir,
                &tag,
                verifying12(fixture),
                server_config(fixture),
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert_eq!(served.connection.suite, Some(chacha), "{tag}");
        }
    }
    completed(&found, 2 * cases.len(), test);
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
fn a_mebibyte_each_way_both_roles() {
    let test = "a_mebibyte_each_way_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let suites = [
        Tls12CipherSuite::EcdheRsaAes256CbcSha384,
        Tls12CipherSuite::EcdheRsaChaCha20Poly1305,
    ];
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        for suite in suites {
            let data = mebibyte();
            let expected = reversed_lines(&data);
            let mut args = strings(&["-tls1_2", "-rev", "-cipher", suite.openssl_name()]);
            args.extend(RSA.args());
            let config = client_config(RSA).protocol_versions(TLS12);
            let sent = data.clone();
            let tag = format!("mebibyte-{}", suite.openssl_name());
            as_client(oracle, &dir, &tag, args, config, move |stream, _| {
                let mut back = vec![0u8; expected.len()];
                stream.write_all(&sent).expect("a mebibyte out");
                stream.read_exact(&mut back).expect("a mebibyte back");
                assert!(back == expected, "the reversed lines");
                stream.close().expect("close_notify");
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest);
            });
            let mut args = verifying12(RSA);
            args.extend(["-cipher".into(), suite.openssl_name().into()]);
            let len = data.len();
            let served = as_server(
                oracle,
                &dir,
                &tag,
                args,
                server_config(RSA),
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
                served.stdout == data,
                "{}: the echoed mebibyte",
                oracle.version
            );
        }
    }
    completed(&found, 2 * suites.len(), test);
}

#[test]
fn renegotiation_is_refused_with_no_renegotiation_both_roles() {
    let test = "renegotiation_is_refused_with_no_renegotiation_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        // `s_client`'s `R` asks oxi-ssl's server to renegotiate: the server
        // answers no_renegotiation, and `s_client` gives up with
        // handshake_failure, as it does against `s_server`.
        let (listener, port) = listen();
        let config = Arc::new(server_config(ECDSA).build().expect("server"));
        let server = thread::spawn(move || {
            let mut stream = Stream::accept(config, accept(&listener)).expect("handshake");
            handshake_done();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).err()
        });
        let mut args = verifying12(ECDSA);
        args.retain(|arg| arg != "-ign_eof");
        let mut client = start_client(oracle, port, &args);
        let feeder = feed(client.stdin.take().expect("stdin"), b"R\n".to_vec());
        let error = server.join().expect("server thread");
        feeder.join().expect("feeder");
        let (_, stderr) = client.finish();
        assert_eq!(
            error.as_ref().and_then(tls_error),
            Some(Error::PeerAlert(AlertDescription::HandshakeFailure)),
            "{}: {stderr}",
            oracle.version
        );
        assert!(
            stderr.contains("no renegotiation"),
            "{}: {stderr}",
            oracle.version
        );

        // `s_server`'s `r` sends oxi-ssl's client a HelloRequest: the
        // client answers no_renegotiation, and `s_server` gives up with
        // handshake_failure.
        let mut args = strings(&["-tls1_2"]);
        args.extend(ECDSA.args());
        let mut server = start_server(oracle, &args);
        let config = Arc::new(
            client_config(ECDSA)
                .protocol_versions(TLS12)
                .build()
                .expect("client"),
        );
        let mut stream = Stream::connect(config, connect(server.port)).expect("handshake");
        handshake_done();
        let stdin = server.stdin.as_mut().expect("stdin");
        stdin.write_all(b"r\n").expect("r");
        stdin.flush().expect("flush");
        let mut rest = Vec::new();
        let error = stream.read_to_end(&mut rest).err();
        drop(stream);
        let output = server.finish();
        assert_eq!(
            error.as_ref().and_then(tls_error),
            Some(Error::PeerAlert(AlertDescription::HandshakeFailure)),
            "{}",
            oracle.version
        );
        assert!(
            output.contains("no renegotiation"),
            "{}: {output}",
            oracle.version
        );
    }
    completed(&found, 2, test);
}

/// The suites a resumption runs in each test: one of each kind of key
/// exchange that leaves a different session behind.
const RESUMED_SUITES: [Tls12CipherSuite; 3] = [
    Tls12CipherSuite::EcdheRsaAes128GcmSha256,
    Tls12CipherSuite::RsaAes256CbcSha256,
    Tls12CipherSuite::PskAes128GcmSha256,
];

/// oxi-ssl's client against `s_server -www` for two connections: a full
/// handshake, then a resumption with the session it made, by ticket or,
/// with tickets off, by session ID from the server's cache.
fn resume12_as_client(oracle: &Oracle, dir: &Path, suite: Tls12CipherSuite, tickets: bool) {
    let tag = format!(
        "resume-{}-{}",
        suite.openssl_name(),
        if tickets { "ticket" } else { "id" }
    );
    let fixture = fixtures_for(suite)[0];
    let keylog = dir.join(format!("{tag}.client.keylog"));
    let _ = std::fs::remove_file(&keylog);
    let mut args = www12(suite, fixture);
    args.extend(["-keylogfile".into(), path_str(&keylog).into()]);
    let server = start_server_for(oracle, 2, &args);
    let store = Arc::new(MemorySessionStore::new(4));
    let lines = Arc::new(Lines::default());
    let mut config = client_config(fixture)
        .protocol_versions(TLS12)
        .tls12_cipher_suites(&[suite])
        .tls12_session_tickets(tickets)
        .session_store(store.clone())
        .key_log(lines.clone());
    if suite.key_exchange().uses_psk() {
        config = config.psk(psk());
    }
    let config = Arc::new(config.build().expect("client config"));
    let what = format!("{} {tag}", oracle.version);
    for resumed in [false, true] {
        let mut stream = Stream::connect(Arc::clone(&config), connect(server.port))
            .unwrap_or_else(|err| panic!("{what}: {err}"));
        handshake_done();
        let connection = stream.connection();
        assert_eq!(connection.is_resumed(), resumed, "{what}");
        assert_eq!(connection.tls12_cipher_suite(), Some(suite), "{what}");
        assert!(connection.extended_master_secret(), "{what}");
        page(&mut stream);
    }
    let output = server.finish();
    std::fs::write(dir.join(format!("{tag}.trace")), &output).expect("trace written");
    assert_eq!(
        output.matches("NewSessionTicket").count(),
        usize::from(tickets),
        "{what}: a ticket after the full handshake only"
    );
    let (ours, our_rsa) = split_rsa(&lines.lines());
    let (theirs, their_rsa) = split_rsa(&oracle_keylog(&keylog));
    assert_eq!(same_keylog(&ours, &theirs, &what), 2, "{what}");
    check_rsa_lines(&their_rsa, false, None, &what);
    let rsa_exchange = suite.key_exchange().uses_rsa_encryption();
    check_rsa_lines(&our_rsa, rsa_exchange, Some(&output), &what);
    let lines = ours;
    let master = |line: &str| line.rsplit(' ').next().unwrap_or_default().to_string();
    assert_eq!(master(&lines[0]), master(&lines[1]), "{what}: one session");
}

/// `s_client -sess_out`, then `s_client -sess_in`, against oxi-ssl's
/// server, by ticket or, with `-no_ticket`, by session ID; then `-sess_in`
/// with `-no_ems`, which oxi-ssl refuses with `handshake_failure`, as
/// OpenSSL's server does (RFC 7627 §5.3).
fn resume12_as_server(oracle: &Oracle, dir: &Path, suite: Tls12CipherSuite, tickets: bool) {
    let tag = format!(
        "resume-{}-{}",
        suite.openssl_name(),
        if tickets { "ticket" } else { "id" }
    );
    let fixture = fixtures_for(suite)[0];
    let lines = Arc::new(Lines::default());
    let mut config = server_config(fixture)
        .protocol_versions(TLS12)
        .tls12_cipher_suites(&[suite])
        .key_log(lines.clone());
    if suite.key_exchange().uses_psk() {
        config = config.psk(psk());
    }
    let config = Arc::new(config.build().expect("server config"));
    let session = dir.join(format!("{tag}.session.pem"));
    let _ = std::fs::remove_file(&session);
    let mut oracle_lines = Vec::new();
    let what = format!("{} {tag} as server", oracle.version);
    for (round, resumed) in [(0, false), (1, true), (2, false)] {
        let refused = round == 2;
        let (listener, port) = listen();
        let server_config = Arc::clone(&config);
        let server =
            thread::spawn(
                move || match Stream::accept(server_config, accept(&listener)) {
                    Ok(mut stream) => {
                        handshake_done();
                        let resumed = stream.connection().is_resumed();
                        ping_pong(&mut stream);
                        Ok(resumed)
                    }
                    Err(err) => Err(tls_error(&err)),
                },
            );
        let keylog = dir.join(format!("{tag}.{round}.server.keylog"));
        let _ = std::fs::remove_file(&keylog);
        let mut args = verifying12(fixture);
        args.extend(cipher_arg(suite));
        if suite.key_exchange().uses_psk() {
            args.extend(psk_args());
        }
        if !tickets {
            args.push("-no_ticket".into());
        }
        if refused {
            args.push("-no_ems".into());
        }
        args.extend(["-keylogfile".into(), path_str(&keylog).into()]);
        let flag = if round == 0 { "-sess_out" } else { "-sess_in" };
        args.extend([flag.into(), path_str(&session).into()]);
        let mut client = start_client(oracle, port, &args);
        let feeder = feed(client.stdin.take().expect("stdin"), b"ping\n".to_vec());
        let outcome = server.join().expect("server thread");
        feeder.join().expect("feeder");
        let (stdout, stderr) = client.finish();
        if refused {
            assert_eq!(
                outcome,
                Err(Some(Error::ExtendedMasterSecretRequired)),
                "{what}"
            );
            assert!(stderr.contains("handshake failure"), "{what}: {stderr}");
            continue;
        }
        assert_eq!(outcome, Ok(resumed), "{what} round {round}");
        assert!(stdout.windows(5).any(|w| w == b"pong\n"), "{what}");
        oracle_lines.extend(oracle_keylog(&keylog));
    }
    let (ours, our_rsa) = split_rsa(&lines.lines());
    let (theirs, their_rsa) = split_rsa(&oracle_lines);
    assert_eq!(same_keylog(&ours, &theirs, &what), 2);
    check_rsa_lines(&our_rsa, false, None, &what);
    let rsa_exchange = suite.key_exchange().uses_rsa_encryption();
    check_rsa_lines(&their_rsa, rsa_exchange, None, &what);
}

#[test]
fn resumption_by_ticket_and_by_session_id_both_roles() {
    let test = "resumption_by_ticket_and_by_session_id_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        for suite in RESUMED_SUITES {
            for tickets in [true, false] {
                resume12_as_client(oracle, &dir, suite, tickets);
                resume12_as_server(oracle, &dir, suite, tickets);
            }
        }
    }
    completed(&found, RESUMED_SUITES.len() * 2 * 4, test);
}

/// A PSK identity hint, sent by `s_server -psk_hint` and passed over by
/// oxi-ssl's client, and sent by oxi-ssl's server, whose `s_client` reads
/// it; and a client whose identity the server does not have, which
/// oxi-ssl's server answers as a wrong key, as RFC 4279 §2 allows.
#[test]
fn psk_identity_hints_and_an_unknown_identity_both_roles() {
    let test = "psk_identity_hints_and_an_unknown_identity_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let mut per_oracle = 0;
    for oracle in &found {
        let dir = scratch(oracle, "tls12_handshake_oracle");
        per_oracle = 0;
        for suite in [
            Tls12CipherSuite::PskAes256GcmSha384,
            Tls12CipherSuite::EcdhePskChaCha20Poly1305,
            Tls12CipherSuite::RsaPskAes128CbcSha256,
            Tls12CipherSuite::DhePskAes256GcmSha384,
        ] {
            let fixture = fixtures_for(suite)[0];
            let tag = format!("hint-{}", suite.openssl_name());
            let mut args = www12(suite, fixture);
            args.extend(strings(&["-psk_hint", "a hint"]));
            let config = client_config(fixture)
                .protocol_versions(TLS12)
                .tls12_cipher_suites(&[suite])
                .psk(psk());
            let run = as_client(oracle, &dir, &tag, args, config, get_page);
            assert!(run.output.contains("psk_identity_hint"), "{tag}");
            assert!(
                run.output.contains("436C69656E745F6964656E74697479"),
                "{tag}"
            );

            let mut args = verifying12(fixture);
            args.extend(cipher_arg(suite));
            args.extend(psk_args());
            let config = server_config(fixture)
                .tls12_cipher_suites(&[suite])
                .psk(psk())
                .psk_identity_hint(b"our hint");
            let served = as_server(
                oracle,
                &dir,
                &tag,
                args,
                config,
                b"ping\n".to_vec(),
                ping_pong,
            );
            assert_eq!(served.connection.suite, Some(suite), "{tag}");
            assert_eq!(served.stdout, b"pong\n", "{tag}");
            per_oracle += 2;
        }

        // An identity oxi-ssl's server does not have: the handshake goes on
        // and the client's Finished fails to open, bad_record_mac.
        let suite = Tls12CipherSuite::PskAes128GcmSha256;
        let fixture = fixtures_for(suite)[0];
        let config = Arc::new(
            server_config(fixture)
                .tls12_cipher_suites(&[suite])
                .psk(ExternalPsk::new(b"someone else", &PSK_KEY).expect("a key"))
                .build()
                .expect("server config"),
        );
        let (listener, port) = listen();
        let server = thread::spawn(move || {
            let tcp = accept(&listener);
            Stream::accept(config, tcp)
                .err()
                .and_then(|err| tls_error(&err))
        });
        let mut args = verifying12(fixture);
        args.extend(cipher_arg(suite));
        args.extend(psk_args());
        let client = start_client(oracle, port, &args);
        let refused = server.join().expect("server thread");
        let (_, stderr) = client.finish();
        assert_eq!(refused, Some(Error::BadRecordMac), "{stderr}");
        assert!(stderr.contains("bad record mac"), "{stderr}");
    }
    completed(&found, per_oracle, test);
}

/// The first answer to a ClientHello: the suite of the ServerHello, or an
/// alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer12 {
    Suite(u16),
    Alert(AlertDescription),
}

/// The answer in the first record of `bytes`, once it has come whole.
fn answer12(bytes: &[u8]) -> Option<Answer12> {
    let len = usize::from(u16::from_be_bytes([*bytes.get(3)?, *bytes.get(4)?]));
    let fragment = bytes.get(5..5 + len)?;
    match bytes[0] {
        21 => Some(Answer12::Alert(AlertDescription::from_code(
            *fragment.get(1)?,
        ))),
        22 if fragment.first() == Some(&2) => {
            let at = 4 + 2 + 32;
            let id_len = usize::from(*fragment.get(at)?);
            let suite = fragment.get(at + 1 + id_len..at + 3 + id_len)?;
            Some(Answer12::Suite(u16::from_be_bytes([suite[0], suite[1]])))
        }
        _ => None,
    }
}

/// `codes` as a list with a two-byte length.
fn list16(codes: &[u16]) -> Vec<u8> {
    let mut out = u16::try_from(2 * codes.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    for code in codes {
        out.extend(code.to_be_bytes());
    }
    out
}

/// A TLS 1.2 ClientHello record offering `suites`, the groups x25519,
/// secp256r1, and ffdhe2048, and `schemes` in signature_algorithms, or no
/// such extension for `None`.
fn hello12(suites: &[u16], schemes: Option<&[u16]>) -> Vec<u8> {
    let mut extensions = Vec::new();
    let mut extension = |code: u16, data: &[u8]| {
        extensions.extend(code.to_be_bytes());
        extensions.extend(u16::try_from(data.len()).expect("short").to_be_bytes());
        extensions.extend(data);
    };
    extension(0xff01, &[0]);
    extension(10, &list16(&[0x001d, 0x0017, 0x0100]));
    extension(11, &[1, 0]);
    if let Some(schemes) = schemes {
        extension(13, &list16(schemes));
    }
    extension(23, &[]);
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    body.push(0);
    body.extend(list16(suites));
    body.extend([1, 0]);
    body.extend(
        u16::try_from(extensions.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend(extensions);
    let mut record = vec![22, 3, 1];
    record.extend(
        u16::try_from(body.len() + 4)
            .expect("one record")
            .to_be_bytes(),
    );
    record.push(1);
    record.extend(&u32::try_from(body.len()).expect("short").to_be_bytes()[1..]);
    record.extend(body);
    record
}

/// A certificate a server is given, for localhost.
#[derive(Clone, Copy, Debug)]
enum Served {
    /// A fixture as it is.
    Fixture(Fixture),
    /// One for the fixture's key, self-signed, with these keyUsage bits,
    /// or with no keyUsage for 0.
    Usage(Fixture, u16),
    /// One for the fixture's key, issued under ECDSA with SHA-256 by the
    /// ECDSA fixture's key in another name.
    Issued(Fixture),
}

impl Served {
    fn certificate(self) -> oxi_ssl::x509::Certificate {
        use oxi_ssl::asn1::DateTime;
        use oxi_ssl::hash::Algorithm as Digest;
        use oxi_ssl::x509::name::attribute;
        use oxi_ssl::x509::{
            Algorithm, AttributeValue, CertificateBuilder, Extension, GeneralName, KeyUsage, Name,
            SubjectAltName, Validity,
        };
        let (fixture, bits, issued) = match self {
            Self::Fixture(fixture) => {
                return certificates(&format!("self/{}.pem", fixture.0)).remove(0);
            }
            Self::Usage(fixture, bits) => (fixture, bits, false),
            Self::Issued(fixture) => (fixture, 0, true),
        };
        let key = private_key(&format!("self/{}.key", fixture.0));
        let name = |text: &str| {
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
        };
        let signer = private_key(&format!(
            "self/{}.key",
            if issued { ECDSA.0 } else { fixture.0 }
        ));
        let issuer = name(if issued {
            "test authority"
        } else {
            "localhost"
        });
        let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
        let mut builder = CertificateBuilder::new(
            9.into(),
            issuer,
            Validity::new(date(2026), date(2036)),
            name("localhost"),
            &key.public_key(),
        )
        .extension(Extension::from_value(
            false,
            &SubjectAltName(vec![GeneralName::DnsName("localhost".into())]),
        ));
        if bits != 0 {
            builder = builder.extension(Extension::from_value(
                true,
                &KeyUsage::new(bits).expect("usage"),
            ));
        }
        let algorithm = Algorithm::for_key(signer.algorithm(), Some(Digest::Sha256))
            .or_else(|| Algorithm::for_key(signer.algorithm(), None))
            .expect("an algorithm");
        builder
            .sign(&signer, algorithm, &mut oxi_ssl::rand::SystemRng)
            .expect("certificate")
    }

    fn fixture(self) -> Fixture {
        match self {
            Self::Fixture(fixture) | Self::Usage(fixture, _) | Self::Issued(fixture) => fixture,
        }
    }

    /// Writes the certificate into `dir` and returns `-cert` and `-key`,
    /// or with `second` `-dcert` and `-dkey`, for an oracle.
    fn args(self, dir: &Path, second: bool) -> Vec<String> {
        let path = dir.join(format!("{self:?}.pem").replace([' ', '(', ')', ',', '"'], "-"));
        std::fs::write(&path, self.certificate().to_pem()).expect("certificate");
        let (cert, key) = if second {
            ("-dcert", "-dkey")
        } else {
            ("-cert", "-key")
        };
        vec![
            cert.into(),
            path_str(&path).to_string(),
            key.into(),
            self.fixture().key(),
        ]
    }

    fn certified(self) -> CertifiedKey {
        CertifiedKey::new(
            vec![self.certificate()],
            private_key(&format!("self/{}.key", self.fixture().0)),
        )
        .expect("certified key")
    }
}

/// A ClientHello the server answers by the certificates it holds, and the
/// answer both oracles give, which oxi-ssl's server must give too
/// (docs/research/tls12-oracle.md).
struct CertificateCase {
    name: &'static str,
    served: &'static [Served],
    strict: bool,
    suites: &'static [u16],
    schemes: Option<&'static [u16]>,
    answer: Answer12,
}

const RSA_KX: u16 = 0x009c;
const ECDHE_RSA: u16 = 0xc02f;
const ECDHE_ECDSA: u16 = 0xc02b;
const DHE_RSA: u16 = 0x009e;
const RSA_PSK_KX: u16 = 0x00ac;
const PSK_KX: u16 = 0x00a8;
const ECDSA_P256_SHA256: u16 = 0x0403;
const RSAE_SHA256: u16 = 0x0804;
const PSS_SHA256: u16 = 0x0809;
const PKCS1_SHA256: u16 = 0x0401;
const ED25519_SCHEME: u16 = 0x0807;
const REFUSED: Answer12 = Answer12::Alert(AlertDescription::HandshakeFailure);
const KEY_ENCIPHERMENT: u16 = 1 << 2;
const KEY_AGREEMENT: u16 = 1 << 4;

const CERTIFICATE_CASES: [CertificateCase; 25] = [
    CertificateCase {
        name: "RSA key exchange, the client lists only an ECDSA scheme",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[RSA_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: REFUSED,
    },
    CertificateCase {
        name: "RSA key exchange, no signature_algorithms",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[RSA_KX],
        schemes: None,
        answer: REFUSED,
    },
    CertificateCase {
        name: "RSA key exchange, the client lists only rsa_pss_pss_sha256",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[RSA_KX],
        schemes: Some(&[PSS_SHA256]),
        answer: REFUSED,
    },
    CertificateCase {
        name: "RSA key exchange, rsa_pss_rsae_sha256",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[RSA_KX],
        schemes: Some(&[RSAE_SHA256]),
        answer: Answer12::Suite(RSA_KX),
    },
    CertificateCase {
        name: "RSA key exchange, rsa_pkcs1_sha256",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[RSA_KX],
        schemes: Some(&[PKCS1_SHA256]),
        answer: Answer12::Suite(RSA_KX),
    },
    CertificateCase {
        name: "RSA key exchange first, then an ECDSA suite the scheme fits",
        served: &[Served::Fixture(RSA), Served::Fixture(ECDSA)],
        strict: false,
        suites: &[RSA_KX, ECDHE_ECDSA],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: REFUSED,
    },
    CertificateCase {
        name: "ECDHE_RSA first, then a PSK suite, with no RSA scheme",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[ECDHE_RSA, PSK_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: REFUSED,
    },
    CertificateCase {
        name: "DHE_RSA first, then a PSK suite, with no RSA scheme",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[DHE_RSA, PSK_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: REFUSED,
    },
    CertificateCase {
        name: "RSA_PSK with no RSA scheme",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[RSA_PSK_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: REFUSED,
    },
    CertificateCase {
        name: "RSA_PSK, rsa_pss_rsae_sha256",
        served: &[Served::Fixture(RSA)],
        strict: false,
        suites: &[RSA_PSK_KX],
        schemes: Some(&[RSAE_SHA256]),
        answer: Answer12::Suite(RSA_PSK_KX),
    },
    CertificateCase {
        name: "an ECDSA certificate with no ECDSA scheme is passed over",
        served: &[Served::Fixture(ECDSA)],
        strict: false,
        suites: &[ECDHE_ECDSA, PSK_KX],
        schemes: Some(&[RSAE_SHA256]),
        answer: Answer12::Suite(PSK_KX),
    },
    CertificateCase {
        name: "an ECDSA certificate with no signature_algorithms is passed over",
        served: &[Served::Fixture(ECDSA)],
        strict: false,
        suites: &[ECDHE_ECDSA, PSK_KX],
        schemes: None,
        answer: Answer12::Suite(PSK_KX),
    },
    CertificateCase {
        name: "an Ed25519 certificate with no Ed25519 scheme is passed over",
        served: &[Served::Fixture(ED25519)],
        strict: false,
        suites: &[ECDHE_ECDSA, PSK_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: Answer12::Suite(PSK_KX),
    },
    CertificateCase {
        name: "an RSASSA-PSS certificate with no PSS scheme is passed over",
        served: &[Served::Fixture(RSA_PSS)],
        strict: false,
        suites: &[ECDHE_RSA, PSK_KX],
        schemes: Some(&[RSAE_SHA256]),
        answer: Answer12::Suite(PSK_KX),
    },
    CertificateCase {
        name: "rsaEncryption and RSASSA-PSS, ECDHE_RSA, rsa_pss_pss_sha256",
        served: &[Served::Fixture(RSA), Served::Fixture(RSA_PSS)],
        strict: false,
        suites: &[ECDHE_RSA],
        schemes: Some(&[PSS_SHA256]),
        answer: Answer12::Suite(ECDHE_RSA),
    },
    CertificateCase {
        name: "rsaEncryption and RSASSA-PSS, RSA key exchange, rsa_pss_pss_sha256",
        served: &[Served::Fixture(RSA), Served::Fixture(RSA_PSS)],
        strict: false,
        suites: &[RSA_KX],
        schemes: Some(&[PSS_SHA256]),
        answer: REFUSED,
    },
    CertificateCase {
        name: "-strict, RSA key exchange, an ECDSA signature the client does not list",
        served: &[Served::Issued(RSA)],
        strict: true,
        suites: &[RSA_KX, PSK_KX],
        schemes: Some(&[RSAE_SHA256]),
        answer: Answer12::Suite(PSK_KX),
    },
    CertificateCase {
        name: "-strict, RSA key exchange, an ECDSA signature the client lists",
        served: &[Served::Issued(RSA)],
        strict: true,
        suites: &[RSA_KX, PSK_KX],
        schemes: Some(&[RSAE_SHA256, ECDSA_P256_SHA256]),
        answer: Answer12::Suite(RSA_KX),
    },
    CertificateCase {
        name: "-strict, ECDHE_RSA, a self-signed certificate's own signature is not checked",
        served: &[Served::Fixture(RSA)],
        strict: true,
        suites: &[ECDHE_RSA, PSK_KX],
        schemes: Some(&[RSAE_SHA256]),
        answer: Answer12::Suite(ECDHE_RSA),
    },
    CertificateCase {
        name: "-strict, RSA key exchange, a self-signed certificate, no RSA scheme",
        served: &[Served::Fixture(RSA)],
        strict: true,
        suites: &[RSA_KX, PSK_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: REFUSED,
    },
    CertificateCase {
        name: "an ECDSA certificate whose keyUsage is keyAgreement is passed over",
        served: &[Served::Usage(ECDSA, KEY_AGREEMENT)],
        strict: false,
        suites: &[ECDHE_ECDSA, PSK_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: Answer12::Suite(PSK_KX),
    },
    CertificateCase {
        name: "an ECDSA certificate whose keyUsage is keyEncipherment is passed over",
        served: &[Served::Usage(ECDSA, KEY_ENCIPHERMENT)],
        strict: false,
        suites: &[ECDHE_ECDSA, PSK_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: Answer12::Suite(PSK_KX),
    },
    CertificateCase {
        name: "an ECDSA certificate with no keyUsage",
        served: &[Served::Usage(ECDSA, 0)],
        strict: false,
        suites: &[ECDHE_ECDSA, PSK_KX],
        schemes: Some(&[ECDSA_P256_SHA256]),
        answer: Answer12::Suite(ECDHE_ECDSA),
    },
    CertificateCase {
        name: "an Ed25519 certificate whose keyUsage is keyAgreement is served",
        served: &[Served::Usage(ED25519, KEY_AGREEMENT)],
        strict: false,
        suites: &[ECDHE_ECDSA, PSK_KX],
        schemes: Some(&[ED25519_SCHEME]),
        answer: Answer12::Suite(ECDHE_ECDSA),
    },
    CertificateCase {
        name: "an RSA certificate whose keyUsage is keyEncipherment signs",
        served: &[Served::Usage(RSA, KEY_ENCIPHERMENT)],
        strict: false,
        suites: &[ECDHE_RSA],
        schemes: Some(&[RSAE_SHA256]),
        answer: Answer12::Suite(ECDHE_RSA),
    },
];

/// Sends each [`CERTIFICATE_CASES`] ClientHello to `s_server` and to
/// oxi-ssl's server, both holding the same certificates and a pre-shared
/// key and following the client's order: which suite each serves, or
/// refuses, by the client's signature schemes and the certificates' keys
/// and keyUsage (RFC 5246 §7.4.2, RFC 8422 §5.3).
#[test]
fn s_server_and_oxi_ssl_choose_a_certificate_alike() {
    let test = "s_server_and_oxi_ssl_choose_a_certificate_alike";
    let (found, _one_at_a_time) = found_oracles(test);
    let mut differing = Vec::new();
    for oracle in &found {
        let dir = scratch(oracle, "tls12_certificate_cases");
        for case in &CERTIFICATE_CASES {
            let wire = hello12(case.suites, case.schemes);
            let mut args = psk_args();
            for (index, served) in case.served.iter().enumerate() {
                args.extend(served.args(&dir, index > 0));
            }
            if case.strict {
                args.push("-strict".into());
            }
            let server = start_server(oracle, &args);
            let mut tcp = connect(server.port);
            tcp.write_all(&wire).expect("ClientHello");
            let mut reply = Vec::new();
            let mut buffer = vec![0u8; 1 << 16];
            while answer12(&reply).is_none() {
                let read = tcp.read(&mut buffer).expect("an answer");
                assert!(
                    read > 0,
                    "{}: {}: the oracle closed",
                    oracle.version,
                    case.name
                );
                reply.extend_from_slice(&buffer[..read]);
            }
            drop(tcp);
            drop(server.finish());
            let oracle_answer = answer12(&reply).expect("an answer");

            let config = ServerConfig::builder(case.served.iter().map(|s| s.certified()).collect())
                .psk(psk())
                .server_preference(false)
                .strict(case.strict)
                .build()
                .expect("server config");
            let mut server =
                Connection::server(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng));
            let oxi_answer = match server.receive(&wire, now()) {
                Ok(()) => answer12(&server.take_output()).expect("an answer"),
                Err(error) => Answer12::Alert(error.alert()),
            };
            eprintln!(
                "{}: {}: s_server {oracle_answer:?}, oxi-ssl {oxi_answer:?}",
                oracle.version, case.name
            );
            assert_eq!(
                oracle_answer, case.answer,
                "{}: {}",
                oracle.version, case.name
            );
            if oxi_answer != case.answer {
                differing.push(format!("{}: {}: {oxi_answer:?}", oracle.version, case.name));
            }
        }
    }
    assert!(
        differing.is_empty(),
        "oxi-ssl answers otherwise: {differing:#?}"
    );
}

/// A TLS 1.2 server certificate whose key signs the key exchange, an
/// ECDSA, Ed25519, or Ed448 one, must let its key sign (RFC 5246 §7.4.2,
/// RFC 8422 §5.3). Both oracles' servers serve an Ed25519 certificate whose
/// keyUsage is keyAgreement alone, and both oracles' clients refuse it with
/// handshake_failure after the chain ("ecc cert not for signing"), as
/// oxi-ssl's client must. In TLS 1.3 neither looks at keyUsage beyond the
/// chain's purpose, and the same certificate serves both ways.
#[test]
fn a_tls12_server_certificate_not_for_signing_is_refused_both_roles() {
    let test = "a_tls12_server_certificate_not_for_signing_is_refused_both_roles";
    let (found, _one_at_a_time) = found_oracles(test);
    let served = Served::Usage(ED25519, KEY_AGREEMENT);
    let mut store = oxi_ssl::x509::TrustStore::new();
    store.add(served.certificate());
    let verifier: Arc<dyn CertificateVerifier> = Arc::new(PathVerifier::for_servers(store));
    for oracle in &found {
        let dir = scratch(oracle, "tls12_not_for_signing");
        let identity = served.args(&dir, false);
        let anchor = identity[1].clone();
        for (flag, versions, refused) in [("-tls1_2", TLS12, true), ("-tls1_3", BOTH, false)] {
            let what = format!("{} {flag}", oracle.version);
            let mut args = strings(&[flag]);
            args.extend(identity.iter().cloned());
            let server = start_server(oracle, &args);
            let config = ClientConfig::builder(Arc::clone(&verifier))
                .server_name("localhost")
                .protocol_versions(versions)
                .build()
                .expect("client config");
            let mut client =
                Connection::client(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng), now())
                    .expect("client");
            let mut tcp = connect(server.port);
            let error = drive(&mut client, &mut tcp, |c| !c.is_handshaking());
            drop(tcp);
            drop(server.finish());
            eprintln!("{what}: oxi-ssl's client against s_server: {error:?}");
            let expected = refused.then_some(Error::CertificateNotForSigning);
            assert_eq!(error, expected, "{what}: oxi-ssl's client");
            match error {
                Some(error) => {
                    assert_eq!(error.alert(), AlertDescription::HandshakeFailure, "{what}");
                }
                None => {
                    assert!(
                        !client.is_handshaking(),
                        "{what}: oxi-ssl's client finished"
                    );
                    handshake_done();
                }
            }

            let config = ServerConfig::builder(vec![served.certified()])
                .protocol_versions(versions)
                .build()
                .expect("server config");
            let mut server =
                Connection::server(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng));
            let (listener, port) = listen();
            let client = start_client(oracle, port, &strings(&[flag, "-CAfile", &anchor]));
            let mut tcp = accept(&listener);
            let error = drive(&mut server, &mut tcp, |c| !c.is_handshaking());
            drop(tcp);
            let (_, stderr) = client.finish();
            eprintln!(
                "{what}: s_client against oxi-ssl's server: {error:?}; {}",
                stderr
                    .lines()
                    .find(|line| line.contains("for signing"))
                    .unwrap_or("")
            );
            let expected = refused.then_some(Error::PeerAlert(AlertDescription::HandshakeFailure));
            assert_eq!(error, expected, "{what}: s_client");
            if !refused {
                assert!(
                    !server.is_handshaking(),
                    "{what}: oxi-ssl's server finished"
                );
                handshake_done();
            }
        }
    }
    completed(&found, 2, test);
}

/// The record a TLS 1.2 record probe sends with its header's version
/// set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape12 {
    /// The sender's own protected record: its Finished in the handshake,
    /// application data after it.
    Protected,
    /// The sender's own `change_cipher_spec` in the handshake; one in the
    /// clear after it.
    ChangeCipherSpec,
    /// A fatal handshake_failure alert in the clear.
    ClearAlert,
    /// The sender's own handshake message in the clear after its first
    /// record (ClientKeyExchange, or the Certificate); a HelloRequest after
    /// the handshake.
    ClearHandshake,
    /// A record of content type 24, which TLS 1.2 does not define.
    UnknownType,
    /// A second `change_cipher_spec` in the clear right after the sender's
    /// own, before its Finished.
    SecondChangeCipherSpec,
}

/// When a TLS 1.2 record probe sends its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage12 {
    /// As the first record: the ClientHello, or the ServerHello with the
    /// rest of its flight.
    First,
    /// In the sender's flights.
    Handshake,
    /// After the handshake.
    After,
}

/// Whom a TLS 1.2 record probe goes to.
#[derive(Clone, Copy)]
enum Target12<'o> {
    Oracle(&'o Oracle),
    OxiSsl,
}

/// What a peer did with a record probe: the alert it sent, if any, and
/// whether it read the application data.
type ProbeAnswer12 = (Option<AlertDescription>, bool);

/// A record of `kind` holding `body`, under `version`.
fn record12(kind: u8, version: [u8; 2], body: &[u8]) -> Vec<u8> {
    let mut record = vec![kind, version[0], version[1], 0];
    record.push(u8::try_from(body.len()).expect("short"));
    record.extend_from_slice(body);
    record
}

/// A record of `shape` in the clear under `version`, as sent after the
/// handshake.
fn clear12(shape: Shape12, version: [u8; 2]) -> Vec<u8> {
    match shape {
        Shape12::ChangeCipherSpec | Shape12::SecondChangeCipherSpec => record12(20, version, &[1]),
        Shape12::ClearAlert => record12(21, version, &[2, 40]),
        Shape12::ClearHandshake => record12(22, version, &[0, 0, 0, 0]),
        Shape12::UnknownType => record12(24, version, &[0]),
        Shape12::Protected => unreachable!("a protected record is the sender's own"),
    }
}

const PROBE12_SUITE: Tls12CipherSuite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;

fn probe12_client() -> Connection {
    let config = client_config(ECDSA)
        .protocol_versions(TLS12)
        .tls12_cipher_suites(&[PROBE12_SUITE])
        .build()
        .expect("config");
    Connection::client(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng), now()).expect("client")
}

fn probe12_server() -> Connection {
    let config = server_config(ECDSA)
        .protocol_versions(TLS12)
        .tls12_cipher_suites(&[PROBE12_SUITE])
        .build()
        .expect("config");
    Connection::server(Arc::new(config), Box::new(oxi_ssl::rand::SystemRng))
}

/// `records` with the one at `at` under `version`.
fn with_version_at(records: &[Vec<u8>], at: usize, version: [u8; 2]) -> Vec<u8> {
    records
        .iter()
        .enumerate()
        .flat_map(|(index, record)| {
            if index == at {
                versioned(record, version)
            } else {
                record.clone()
            }
        })
        .collect()
}

/// Sends a server a TLS 1.2 record of `shape` under `version` from
/// oxi-ssl's client, at `stage`; with `close` the client closes after it.
fn probe12_to_server(
    target: Target12<'_>,
    stage: Stage12,
    shape: Shape12,
    version: [u8; 2],
    close: bool,
) -> ProbeAnswer12 {
    let mut client = probe12_client();
    let mut receiver = match target {
        Target12::Oracle(oracle) => {
            let mut args = strings(&["-tls1_2"]);
            args.extend(cipher_arg(PROBE12_SUITE));
            args.extend(ECDSA.args());
            let server = start_server(oracle, &args);
            Receiver::Server(connect(server.port), server)
        }
        Target12::OxiSsl => Receiver::OxiSsl(Box::new(probe12_server())),
    };
    let hello = client.take_output();
    if stage == Stage12::First {
        return receiver.answer(&mut client, &versioned(&hello, version), b"ping", close);
    }
    receiver.round(&mut client, &hello, Connection::has_output);
    let flight = split_records(&client.take_output());
    assert_eq!(
        flight.iter().map(|record| record[0]).collect::<Vec<_>>(),
        [22, 20, 22],
        "ClientKeyExchange, change_cipher_spec, and Finished"
    );
    let probe: Vec<u8> = match (stage, shape) {
        (Stage12::First, _) => unreachable!("sent above"),
        (Stage12::Handshake, Shape12::Protected) => with_version_at(&flight, 2, version),
        (Stage12::Handshake, Shape12::ChangeCipherSpec) => with_version_at(&flight, 1, version),
        (Stage12::Handshake, Shape12::ClearHandshake) => with_version_at(&flight, 0, version),
        (Stage12::Handshake, Shape12::ClearAlert) => record12(21, version, &[2, 40]),
        (Stage12::Handshake, Shape12::UnknownType) => record12(24, version, &[0]),
        (Stage12::Handshake, Shape12::SecondChangeCipherSpec) => [
            flight[..2].concat(),
            record12(20, version, &[1]),
            flight[2].clone(),
        ]
        .concat(),
        (Stage12::After, _) => {
            receiver.round(&mut client, &flight.concat(), |c| !c.is_handshaking());
            if shape == Shape12::Protected {
                client.send(b"ping\n").expect("data");
                versioned(&client.take_output(), version)
            } else {
                clear12(shape, version)
            }
        }
    };
    receiver.answer(&mut client, &probe, b"ping", close)
}

/// Sends a client a TLS 1.2 record of `shape` under `version` from
/// oxi-ssl's server, at `stage`; with `close` the server closes after it.
fn probe12_to_client(
    target: Target12<'_>,
    stage: Stage12,
    shape: Shape12,
    version: [u8; 2],
    close: bool,
) -> ProbeAnswer12 {
    let mut server = probe12_server();
    let mut receiver = match target {
        Target12::Oracle(oracle) => {
            let (listener, port) = listen();
            let mut args = strings(&["-tls1_2"]);
            args.extend(cipher_arg(PROBE12_SUITE));
            let client = start_client(oracle, port, &args);
            Receiver::Client(accept(&listener), client)
        }
        Target12::OxiSsl => Receiver::OxiSsl(Box::new(probe12_client())),
    };
    receiver.round(&mut server, &[], Connection::has_output);
    let flight = split_records(&server.take_output());
    assert!(flight.len() >= 2, "the ServerHello and more records");
    let probe: Vec<u8> = match (stage, shape) {
        // A client that takes the flight sends its own, and waits for the
        // server's Finished before it reads a close_notify: when it should
        // take it, the server finishes first.
        (Stage12::First, _) | (Stage12::Handshake, Shape12::ClearHandshake) => {
            let at = usize::from(stage == Stage12::Handshake);
            let changed = with_version_at(&flight, at, version);
            // A first record whose version does not start with 3 is not
            // TLS, and gets no answer.
            if close && version[0] == 3 {
                receiver.round(&mut server, &changed, Connection::has_output);
                server.take_output()
            } else {
                changed
            }
        }
        (Stage12::Handshake, Shape12::ClearAlert) => {
            [flight[0].clone(), record12(21, version, &[2, 40])].concat()
        }
        (Stage12::Handshake, Shape12::UnknownType) => {
            [flight[0].clone(), record12(24, version, &[0])].concat()
        }
        (Stage12::Handshake, _) => {
            receiver.round(&mut server, &flight.concat(), Connection::has_output);
            let last = split_records(&server.take_output());
            let change = last
                .iter()
                .position(|record| record[0] == 20)
                .expect("change_cipher_spec");
            match shape {
                Shape12::Protected => with_version_at(&last, last.len() - 1, version),
                Shape12::ChangeCipherSpec => with_version_at(&last, change, version),
                _ => [
                    last[..=change].concat(),
                    record12(20, version, &[1]),
                    last[change + 1..].concat(),
                ]
                .concat(),
            }
        }
        (Stage12::After, _) => {
            receiver.round(&mut server, &flight.concat(), Connection::has_output);
            let mut out = server.take_output();
            if shape == Shape12::Protected {
                server.send(b"pong\n").expect("data");
                out.extend(versioned(&server.take_output(), version));
            } else {
                out.extend(clear12(shape, version));
            }
            out
        }
    };
    receiver.answer(&mut server, &probe, b"pong", close)
}

/// What both oracles answer a TLS 1.2 record probe with, which oxi-ssl must
/// answer too (docs/research/tls12-oracle.md, "Record versions"): once TLS
/// 1.2 is chosen, every record must carry 0x0303, checked at its header
/// before its type, or it is refused with protocol_version, but for an
/// alert in the clear, which may carry any version starting with 3; and
/// once the peer's records are protected, every record is opened before its
/// type is looked at, so one in the clear is bad_record_mac.
fn record12_probe_answer(stage: Stage12, shape: Shape12, version: [u8; 2]) -> ProbeAnswer12 {
    let right = version == [3, 3];
    let refused = |otherwise: Option<AlertDescription>| {
        if right {
            otherwise
        } else {
            Some(AlertDescription::ProtocolVersion)
        }
    };
    match (stage, shape) {
        (Stage12::First, _) => (None, false),
        (Stage12::Handshake, Shape12::ClearAlert) if version[0] == 3 => (None, false),
        (Stage12::Handshake, Shape12::UnknownType) => {
            (refused(Some(AlertDescription::UnexpectedMessage)), false)
        }
        (Stage12::Handshake, Shape12::SecondChangeCipherSpec) | (Stage12::After, _)
            if shape != Shape12::Protected =>
        {
            (refused(Some(AlertDescription::BadRecordMac)), false)
        }
        (Stage12::After, _) => (refused(None), right),
        (Stage12::Handshake, _) => (refused(None), false),
    }
}

/// Every TLS 1.2 record probe, sent to both oracles and to oxi-ssl in
/// memory, both roles. Each answer must be the one
/// [`record12_probe_answer`] gives.
#[test]
fn tls12_record_versions_and_types_both_roles() {
    let (found, _one_at_a_time) = found_oracles("tls12_record_versions_and_types_both_roles");
    let mut targets: Vec<Target12<'_>> = found.iter().map(Target12::Oracle).collect();
    targets.push(Target12::OxiSsl);
    let shapes = [
        Shape12::Protected,
        Shape12::ChangeCipherSpec,
        Shape12::ClearAlert,
        Shape12::ClearHandshake,
        Shape12::UnknownType,
        Shape12::SecondChangeCipherSpec,
    ];
    let versions = [[3, 3], [3, 1], [3, 0], [3, 4], [4, 3], [0xfe, 0xfd]];
    let mut cases = vec![
        (Stage12::First, Shape12::Protected, [3, 1]),
        (Stage12::First, Shape12::Protected, [4, 3]),
    ];
    for stage in [Stage12::Handshake, Stage12::After] {
        for shape in shapes {
            if stage == Stage12::After && shape == Shape12::SecondChangeCipherSpec {
                continue;
            }
            for version in versions {
                cases.push((stage, shape, version));
            }
        }
    }
    let mut differing = Vec::new();
    for target in targets {
        let name = match target {
            Target12::Oracle(oracle) => oracle.version.clone(),
            Target12::OxiSsl => "oxi-ssl".to_string(),
        };
        for to_server in [true, false] {
            for &(stage, shape, version) in &cases {
                let expected = record12_probe_answer(stage, shape, version);
                let close = expected.0.is_none();
                let answer = if to_server {
                    probe12_to_server(target, stage, shape, version, close)
                } else {
                    probe12_to_client(target, stage, shape, version, close)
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
