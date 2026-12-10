//! The fixtures, the key log collector, and the oracle processes of
//! `tls13_handshake_oracle`: one `s_server` or `s_client` at a time on a
//! loopback port, each stopped by its PID.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::tls::{AlertDescription, Connection, Error, KeyLog};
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

/// A trust store holding the certificates of a PEM fixture.
pub fn store(relative: &str) -> TrustStore {
    let mut store = TrustStore::new();
    for certificate in certificates(relative) {
        store.add(certificate);
    }
    store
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

    fn log_rsa(&self, encrypted_prefix: &[u8; 8], premaster: &[u8]) {
        self.0.lock().expect("lock").push(format!(
            "RSA {} {}",
            to_hex(encrypted_prefix),
            to_hex(premaster)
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

pub fn oracle_command(oracle: &Oracle) -> Command {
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

/// Writes all of `data` to `stdin` from a thread.
pub fn feed(mut stdin: ChildStdin, data: Vec<u8>) -> JoinHandle<()> {
    thread::spawn(move || {
        let _ = stdin.write_all(&data);
        let _ = stdin.flush();
        drop(stdin);
    })
}

/// The records of `bytes`, each whole.
pub fn split_records(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    let mut rest = bytes;
    while rest.len() >= 5 {
        let len = 5 + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        records.push(rest[..len].to_vec());
        rest = &rest[len..];
    }
    records
}

/// `record` with its header's version set to `version`.
pub fn versioned(record: &[u8], version: [u8; 2]) -> Vec<u8> {
    let mut record = record.to_vec();
    record[1..3].copy_from_slice(&version);
    record
}

/// Sends `probe` and reads what the peer sends back until it closes, or
/// for [`PROBE_QUIET`] after its last byte: the transport stays open, as
/// both oracles answer an end of input without close_notify with
/// decode_error.
pub fn answer_to(tcp: &mut TcpStream, probe: &[u8]) -> Vec<u8> {
    let _ = tcp.write_all(probe);
    tcp.set_read_timeout(Some(PROBE_QUIET)).expect("timeout");
    let mut answer = Vec::new();
    let mut buffer = vec![0u8; 1 << 16];
    while let Ok(read @ 1..) = tcp.read(&mut buffer) {
        answer.extend_from_slice(&buffer[..read]);
    }
    answer
}

/// How long a record probe waits for more of an answer from a peer that
/// neither answers nor closes.
pub const PROBE_QUIET: Duration = Duration::from_secs(10);

/// Whether `haystack` holds `needle`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The side a record probe is sent to: an oracle's `s_server` or
/// `s_client` on loopback, or oxi-ssl's own side in memory.
pub enum Receiver {
    Server(TcpStream, Server),
    Client(TcpStream, Client),
    OxiSsl(Box<Connection>),
}

impl Receiver {
    /// Sends `bytes`, and moves what comes back into `sender` until `done`
    /// says the sender has what it waits for.
    pub fn round(
        &mut self,
        sender: &mut Connection,
        bytes: &[u8],
        done: impl Fn(&Connection) -> bool,
    ) {
        match self {
            Self::Server(tcp, _) | Self::Client(tcp, _) => {
                tcp.write_all(bytes).expect("sends");
                let mut buffer = vec![0u8; 1 << 16];
                while !done(sender) {
                    let read = tcp.read(&mut buffer).expect("an answer");
                    assert!(read > 0, "the oracle closed");
                    sender
                        .receive(&buffer[..read], now())
                        .expect("the oracle's records");
                }
            }
            Self::OxiSsl(receiver) => {
                if !bytes.is_empty() {
                    receiver.receive(bytes, now()).expect("oxi-ssl takes them");
                }
                sender
                    .receive(&receiver.take_output(), now())
                    .expect("oxi-ssl's records");
                assert!(done(sender), "one round in memory");
            }
        }
    }

    /// Sends `probe`, then, with `close`, `sender`'s close_notify, so a
    /// receiver that took the probe closes too; and returns the alert the
    /// receiver sent, as `sender` reads it, and whether the receiver read the
    /// application data `data`.
    pub fn answer(
        self,
        sender: &mut Connection,
        probe: &[u8],
        data: &[u8],
        close: bool,
    ) -> (Option<AlertDescription>, bool) {
        let mut probe = probe.to_vec();
        if close && sender.close().is_ok() {
            probe.extend(sender.take_output());
        }
        let (answer, took) = match self {
            Self::Server(mut tcp, server) => {
                let answer = answer_to(&mut tcp, &probe);
                drop(tcp);
                (answer, holds(server.finish().as_bytes(), data))
            }
            Self::Client(mut tcp, client) => {
                let answer = answer_to(&mut tcp, &probe);
                drop(tcp);
                (answer, holds(&client.finish().0, data))
            }
            Self::OxiSsl(mut receiver) => {
                let _ = receiver.receive(&probe, now());
                let mut buffer = vec![0u8; 1 << 16];
                let read = receiver.read(&mut buffer);
                (receiver.take_output(), holds(&buffer[..read], data))
            }
        };
        let alert = match sender.receive(&answer, now()) {
            Err(Error::PeerAlert(description)) => Some(description),
            _ => None,
        };
        (alert, took)
    }
}
