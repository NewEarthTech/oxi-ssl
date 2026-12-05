//! The fixtures, the key log collector, and the oracle processes of
//! `tls13_handshake_oracle`: one `s_server` or `s_client` at a time on a
//! loopback port, each stopped by its PID.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::tls::{CertificateVerifier, CertifiedKey, KeyLog, PathVerifier, SignatureScheme};
use oxi_ssl::x509::{Certificate, TrustStore};
use oxi_ssl_conformance::{Oracle, kat, to_hex};

/// Held by each test for its whole run, so one oracle process runs at a
/// time even when the test harness runs tests in parallel.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Waits until no other test of this file runs an oracle.
pub fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How long any one step of a session may take.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// The fixtures of `scripts/tls-fixtures.sh`, which both oracle versions
/// write byte for byte the same.
pub fn fixtures() -> PathBuf {
    kat::vectors_dir().join("oracle/4.1.1/tls")
}

pub fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// A certificate or chain read from a PEM fixture.
pub fn certificates(relative: &str) -> Vec<Certificate> {
    let text = std::fs::read(fixtures().join(relative)).expect("fixture");
    Certificate::from_pem_all(&text).expect("certificates")
}

pub fn private_key(relative: &str) -> PrivateKey {
    let text = std::fs::read(fixtures().join(relative)).expect("fixture");
    PrivateKey::from_pem(&text).expect("private key")
}

/// The name of the self-signed fixture whose key signs with `scheme`: the
/// scheme's name, or one RSA key for the three digests of each kind of
/// RSASSA-PSS scheme.
pub fn fixture_name(scheme: SignatureScheme) -> &'static str {
    match scheme.name() {
        name if name.starts_with("rsa_pss_rsae_") => "rsa_pss_rsae",
        name if name.starts_with("rsa_pss_pss_") => "rsa_pss_pss",
        name => name,
    }
}

/// The self-signed fixture for `scheme` as a certified key.
pub fn self_certified(scheme: SignatureScheme) -> CertifiedKey {
    let name = fixture_name(scheme);
    CertifiedKey::new(
        certificates(&format!("self/{name}.pem")),
        private_key(&format!("self/{name}.key")),
    )
    .expect("certified key")
}

/// A trust store holding the certificates of a PEM fixture.
pub fn store(relative: &str) -> TrustStore {
    let mut store = TrustStore::new();
    for certificate in certificates(relative) {
        store.add(certificate);
    }
    store
}

/// A verifier of servers' chains trusting the self-signed fixture for
/// `scheme`.
pub fn self_verifier(scheme: SignatureScheme) -> Arc<dyn CertificateVerifier> {
    let anchors = store(&format!("self/{}.pem", fixture_name(scheme)));
    Arc::new(PathVerifier::for_servers(anchors))
}

/// A verifier of clients' chains trusting the self-signed fixture for
/// `scheme`.
pub fn self_client_verifier(scheme: SignatureScheme) -> Arc<dyn CertificateVerifier> {
    let anchors = store(&format!("self/{}.pem", fixture_name(scheme)));
    Arc::new(PathVerifier::for_clients(anchors))
}

/// The three-level ML-DSA chain: leaf and intermediate, and its root.
pub fn chain_certified() -> (CertifiedKey, Arc<dyn CertificateVerifier>) {
    let mut chain = certificates("chain/leaf.pem");
    chain.extend(certificates("chain/intermediate.pem"));
    let certified = CertifiedKey::new(chain, private_key("chain/leaf.key")).expect("chain");
    (
        certified,
        Arc::new(PathVerifier::for_servers(store("chain/root.pem"))),
    )
}

/// Collects key log lines as the oracle writes them: `LABEL client_random
/// secret` in lowercase hex.
#[derive(Default)]
pub struct Lines(Mutex<Vec<String>>);

impl KeyLog for Lines {
    fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]) {
        self.0.lock().expect("lock").push(format!(
            "{label} {} {}",
            to_hex(client_random),
            to_hex(secret)
        ));
    }
}

impl Lines {
    pub fn lines(&self) -> Vec<String> {
        self.0.lock().expect("lock").clone()
    }
}

/// The lines of an oracle key log file, without its comment.
pub fn oracle_keylog(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).expect("the oracle wrote its key log");
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// Checks that two key logs hold the same lines, and returns how many.
pub fn same_keylog(ours: &[String], oracle: &[String], what: &str) -> usize {
    let mut a = ours.to_vec();
    let mut b = oracle.to_vec();
    a.sort();
    b.sort();
    assert_eq!(a, b, "{what}: key logs differ");
    a.len()
}

/// A per-oracle scratch folder.
pub fn scratch(oracle: &Oracle, test: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(test)
        .join(format!("{major}.{minor}.{patch}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

pub fn now() -> oxi_ssl::tls::UnixTime {
    oxi_ssl::tls::UnixTime(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
}

/// A process stopped by its PID when dropped.
pub struct Process {
    pub child: Child,
    pub what: String,
}

impl Process {
    /// Waits for the process to exit by itself, and returns whether it
    /// exited with status 0.
    pub fn wait(&mut self) -> bool {
        let start = Instant::now();
        while start.elapsed() < TIMEOUT {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.success();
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

fn oracle_command(oracle: &Oracle) -> Command {
    let mut command = oracle.command();
    command.env("OPENSSL_CONF", "/dev/null").env("LC_ALL", "C");
    command
}

/// A running `s_server`: its port, its output as it is read, and its input.
pub struct Server {
    pub process: Process,
    pub port: u16,
    pub stdin: Option<ChildStdin>,
    output: JoinHandle<String>,
}

impl Server {
    /// Waits for the server to exit, and returns its output.
    pub fn finish(mut self) -> String {
        drop(self.stdin.take());
        self.process.wait();
        self.output.join().expect("s_server output")
    }
}

/// Starts `s_server` on a loopback port with `args` and `-trace`, for one
/// connection.
pub fn start_server(oracle: &Oracle, args: &[String]) -> Server {
    start_server_for(oracle, 1, args)
}

/// Starts `s_server` on a loopback port with `args` and `-trace`, for
/// `connections` connections one after another, as a resumption needs:
/// the server's ticket key lives as long as its process.
pub fn start_server_for(oracle: &Oracle, connections: usize, args: &[String]) -> Server {
    let mut child = oracle_command(oracle)
        .args([
            "s_server",
            "-accept",
            "127.0.0.1:0",
            "-naccept",
            &connections.to_string(),
            "-trace",
        ])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("s_server starts");
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let process = Process {
        child,
        what: format!("{} s_server", oracle.version),
    };
    let mut lines = BufReader::new(stdout).lines();
    let mut head = String::new();
    let port = loop {
        let Some(Ok(line)) = lines.next() else {
            let mut err = String::new();
            let _ = stderr.read_to_string(&mut err);
            panic!("s_server exited before ACCEPT: {head}{err}");
        };
        head.push_str(&line);
        head.push('\n');
        if let Some(address) = line.strip_prefix("ACCEPT ") {
            let port = address.rsplit(':').next().unwrap_or_default();
            break port.parse::<u16>().expect("ACCEPT host:port");
        }
    };
    thread::spawn(move || {
        let mut err = String::new();
        let _ = stderr.read_to_string(&mut err);
    });
    let output = thread::spawn(move || {
        let mut text = head;
        for line in lines.map_while(Result::ok) {
            text.push_str(&line);
            text.push('\n');
        }
        text
    });
    Server {
        process,
        port,
        stdin,
        output,
    }
}

/// Connects to a server on loopback.
pub fn connect(port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", port)).expect("connects");
    stream.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    stream.set_write_timeout(Some(TIMEOUT)).expect("timeout");
    stream
}

/// A running `s_client`: its input and its two outputs.
pub struct Client {
    pub process: Process,
    pub stdin: Option<ChildStdin>,
    stdout: JoinHandle<Vec<u8>>,
    stderr: JoinHandle<String>,
}

impl Client {
    /// Waits for the client to exit, and returns its stdout and stderr.
    pub fn finish(mut self) -> (Vec<u8>, String) {
        drop(self.stdin.take());
        self.process.wait();
        (
            self.stdout.join().expect("s_client stdout"),
            self.stderr.join().expect("s_client stderr"),
        )
    }
}

/// Starts `s_client -brief` against a loopback port with `args`.
pub fn start_client(oracle: &Oracle, port: u16, args: &[String]) -> Client {
    let mut child = oracle_command(oracle)
        .args([
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-brief",
        ])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("s_client starts");
    let stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let stdout = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        bytes
    });
    let stderr = thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    Client {
        process: Process {
            child,
            what: format!("{} s_client", oracle.version),
        },
        stdin,
        stdout,
        stderr,
    }
}

/// A loopback listener for an oxi-ssl server and its port.
pub fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listens");
    let port = listener.local_addr().expect("address").port();
    (listener, port)
}

/// Accepts one connection, giving up after [`TIMEOUT`].
pub fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).expect("nonblocking");
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).expect("blocking");
                stream.set_read_timeout(Some(TIMEOUT)).expect("timeout");
                stream.set_write_timeout(Some(TIMEOUT)).expect("timeout");
                return stream;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < TIMEOUT, "no client connected");
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => panic!("accept: {err}"),
        }
    }
}

/// What `s_client -brief` printed about the connection, as `key: value`.
pub fn brief(stderr: &str) -> HashMap<String, String> {
    stderr
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}

/// The group `s_client -brief` printed: `Negotiated TLS1.3 group` for the
/// ML-KEM and hybrid groups, and for the others only `Peer Temp Key`, such
/// as `ECDH, prime256v1, 256 bits` or `X25519, 253 bits`.
pub fn brief_group(brief: &HashMap<String, String>) -> Option<String> {
    if let Some(group) = brief.get("Negotiated TLS1.3 group") {
        return Some(group.clone());
    }
    let key = brief.get("Peer Temp Key")?;
    let mut fields = key.split(", ");
    let name = match fields.next()? {
        "ECDH" => match fields.next()? {
            "prime256v1" => "secp256r1",
            other => other,
        },
        "X25519" => "x25519",
        "X448" => "x448",
        other => other,
    };
    Some(name.to_string())
}

/// What `s_server -trace` printed about the handshake it sent: the cipher
/// suite and group of its ServerHello and the scheme of its
/// CertificateVerify.
pub struct Traced {
    pub suite: String,
    /// The code point of the group: the trace names x25519 `ecdh_x25519`
    /// and secp256r1 `secp256r1 (P-256)`, and ends every line with the code.
    pub group: Option<u16>,
    pub scheme: String,
}

pub fn traced(output: &str) -> Traced {
    let suite = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("cipher_suite {"))
        .filter_map(|rest| rest.split_whitespace().last())
        .next_back()
        .unwrap_or_default()
        .to_string();
    let after_server_hello = output
        .rfind("ServerHello, Length=")
        .map_or("", |at| &output[at..]);
    let group = after_server_hello
        .lines()
        .find_map(|line| line.trim().strip_prefix("NamedGroup: "))
        .and_then(|rest| rest.rsplit('(').next())
        .and_then(|code| code.trim_end_matches(')').parse().ok());
    let scheme = output
        .find("CertificateVerify, Length=")
        .map_or("", |at| &output[at..])
        .lines()
        .find_map(|line| line.trim().strip_prefix("Signature Algorithm: "))
        .filter(|rest| rest.contains("(0x"))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_default()
        .to_string();
    Traced {
        suite,
        group,
        scheme,
    }
}

/// Whether `oracle` can sign and verify TLS 1.3 handshakes with `scheme`.
pub fn oracle_has_scheme(oracle: &Oracle, scheme: SignatureScheme) -> bool {
    let out = oracle_command(oracle)
        .args(["list", "-tls-signature-algorithms"])
        .output()
        .expect("oracle runs");
    String::from_utf8_lossy(&out.stdout)
        .split([':', '\n'])
        .any(|name| name.trim() == scheme.name())
}

/// Writes all of `data` to `stdin` from a thread.
pub fn feed(mut stdin: ChildStdin, data: Vec<u8>) -> JoinHandle<()> {
    thread::spawn(move || {
        let _ = stdin.write_all(&data);
        let _ = stdin.flush();
        drop(stdin);
    })
}
