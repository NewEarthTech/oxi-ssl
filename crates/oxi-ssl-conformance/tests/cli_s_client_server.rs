//! `oxi-ssl s_client` and `oxi-ssl s_server` against every oracle, in both
//! pairings: oxi-ssl's `s_client` against `openssl s_server`, and `openssl
//! s_client` against oxi-ssl's `s_server`.
//!
//! Each case runs three times per oracle: the oracle on both sides, which
//! is the reference, then oxi-ssl in the client's role, then oxi-ssl in
//! the server's. The side oxi-ssl plays must give the oracle's exit code,
//! the same `-brief` lines on stderr (the oracle's error-stack lines
//! dropped, which oxi-ssl does not print) and the same data on stdout; and
//! the two sides' `-keylogfile`s must hold the same lines. Every place
//! where oxi-ssl prints otherwise is in [`DIFFERENCES`] with its rule
//! (docs/research/cli-s-client-server.md), and every entry there must
//! still differ.
//!
//! The matrix: every TLS 1.3 group and suite, every TLS 1.2 suite, the
//! ML-DSA, ECDSA, Ed25519 and RSA certificates, client authentication,
//! ALPN, SNI with `-cert2`, resumption with `-reconnect` and, against
//! oxi-ssl's server, `-sess_out`/`-sess_in`, pre-shared keys, 0-RTT data,
//! chains refused under `-verify_return_error`, refused handshakes, a
//! failed connect, and a mebibyte each way through `-rev`.
//!
//! One process pair runs at a time, each server on a loopback port of its
//! own; a client that finds the port not yet open is started again, for
//! up to 30 seconds, and every process is stopped by its PID. The binary
//! is built as in cli_dgst.rs.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl::tls::Tls12CipherSuite;
use oxi_ssl_conformance::{Oracle, kat, oracles};

/// How long a process may run.
const DEADLINE: Duration = Duration::from_secs(90);
/// How long a client keeps trying a server that is not listening yet.
const START: Duration = Duration::from_secs(30);
/// The pre-shared key of the PSK cases.
const PSK: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

/// Where oxi-ssl prints otherwise than the oracle: the case name (or a
/// prefix ending in `*`), the role oxi-ssl plays, what differs, and the
/// rule.
const DIFFERENCES: &[(&str, Role, Part, &str)] = &[
    ("client-auth/*", Role::Client, Part::Stderr, REQUESTED),
    (
        "client-auth/missing",
        Role::Client,
        Part::Code,
        ALERT_AFTER_EOF,
    ),
    (
        "tls12/DHE-PSK-AES128-CCM8",
        Role::Client,
        Part::Code,
        SMALL_DH,
    ),
    (
        "tls12/DHE-PSK-AES256-CCM8",
        Role::Client,
        Part::Code,
        SMALL_DH,
    ),
    (UNPINNED, Role::Client, Part::Suite, SUITE_ORDER),
    (UNPINNED, Role::Server, Part::Suite, SUITE_ORDER),
    ("full-*", Role::Client, Part::Stdout, SESSION_FIELDS),
    ("full-*", Role::Server, Part::Stdout, SESSION_FIELDS),
    (
        "refused/*",
        Role::Client,
        Part::Keylog,
        CLIENT_HANDSHAKE_SECRET,
    ),
];

/// `Requested Signature Algorithms:`, the server's CertificateRequest
/// list, which the TLS library does not hand out.
const REQUESTED: &str = "the library does not expose the CertificateRequest";
/// A TLS 1.3 server that requires a certificate refuses the client after
/// the client's handshake has ended; the oracle's client reads that alert
/// before the end of stdin, and oxi-ssl's ends first (exit 0, `DONE`).
const ALERT_AFTER_EOF: &str = "stdin's end is read before the server's late alert";
/// At `@SECLEVEL=0`, 3.5.10's server sends 1024-bit DH parameters for a
/// DHE_PSK suite with an ECDSA certificate; the TLS library's client takes
/// FFDHE and MODP groups of 2048 bits or more only (RFC 7919 §3), so it
/// refuses the handshake where 3.5.10's client goes on. 4.1.1 sends 2048
/// bits and agrees.
const SMALL_DH: &str = "the library refuses DH groups under 2048 bits";
/// The cases whose options pin no suite, which `DIFFERENCES` names by this
/// word.
const UNPINNED: &str = "<no -cipher or -ciphersuites>";
/// The TLS library prefers ChaCha20-Poly1305 by default (AES-GCM without
/// AES-NI runs 36 to 49 times slower than OpenSSL's): its client offers it
/// first, and its TLS 1.2 server picks from its own order, ChaCha20 first,
/// OpenSSL's relative order otherwise. Where no option pins the suite, the
/// `Ciphersuite:` line names another suite than the oracle's.
const SUITE_ORDER: &str = "the library prefers ChaCha20-Poly1305";
/// The session's random fields (session ID, resumption PSK, master key,
/// ticket, start time), which the library does not hand out, and the
/// handshake byte counts of a different ClientHello.
const SESSION_FIELDS: &str = "random and unexposed session fields in the full output";
/// The library logs CLIENT_HANDSHAKE_TRAFFIC_SECRET when it derives it, at
/// the ServerHello; OpenSSL's client logs it only once the server's
/// Finished has verified, so a chain refused before that leaves it out.
const CLIENT_HANDSHAKE_SECRET: &str = "the library logs the client handshake secret earlier";

/// One process pair at a time, across the tests of this file.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Which side oxi-ssl plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    Client,
    Server,
}

/// What a comparison looks at: the `Ciphersuite:` lines of stderr are
/// compared apart from its other lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Code,
    Suite,
    Stderr,
    Stdout,
    Keylog,
}

/// The `oxi-ssl` binary, built on first use.
fn oxi_ssl() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .unwrap_or_else(|| panic!("{}: no target folder", env!("CARGO_TARGET_TMPDIR")));
        let exe = std::env::current_exe().unwrap_or_else(|err| panic!("current_exe: {err}"));
        let dir = exe
            .ancestors()
            .find(|dir| dir.parent() == Some(target))
            .unwrap_or_else(|| panic!("{} is not under {}", exe.display(), target.display()));
        let profile = match dir.file_name().and_then(OsStr::to_str) {
            Some("debug") | None => "test",
            Some(other) => other,
        };
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--profile", profile])
            .args(["-p", "oxi-ssl-cli", "--bin", "oxi-ssl"])
            .status()
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

/// The fixtures of `scripts/tls-fixtures.sh`.
fn fixture(relative: &str) -> String {
    kat::vectors_dir()
        .join("oracle/4.1.1/tls")
        .join(relative)
        .to_str()
        .expect("utf-8 path")
        .to_string()
}

/// A scratch folder for one test and oracle.
fn scratch(test: &str, oracle: &Oracle) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_s_client_server")
        .join(test)
        .join(format!("{major}.{minor}.{patch}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

fn command(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    command.env("OPENSSL_CONF", "/dev/null").env("LC_ALL", "C");
    command
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

/// A self-signed identity: `-cert` and `-key`.
fn identity(name: &str) -> Vec<String> {
    vec![
        "-cert".into(),
        fixture(&format!("self/{name}.pem")),
        "-key".into(),
        fixture(&format!("self/{name}.key")),
    ]
}

/// Client options that check the server's self-signed `name` certificate.
fn trusting(name: &str) -> Vec<String> {
    vec![
        "-CAfile".into(),
        fixture(&format!("self/{name}.pem")),
        "-verify_return_error".into(),
    ]
}

/// A process stopped by its PID when dropped, with its output read from
/// threads.
struct Process {
    child: Child,
    /// A server's stdin, held open while it runs, as the oracle's server
    /// treats the end of stdin as the end of the connection.
    held: Option<std::process::ChildStdin>,
    stdout: Option<thread::JoinHandle<Vec<u8>>>,
    stderr: Option<thread::JoinHandle<Vec<u8>>>,
}

impl Process {
    /// A server, whose stdin stays open until it is finished.
    fn server(mut command: Command) -> Self {
        let mut process = Self::spawn(command.stdin(Stdio::piped()), None);
        process.held = process.child.stdin.take();
        process
    }

    /// A client, fed `stdin` and then its end.
    fn client(command: &mut Command, stdin: Vec<u8>, hold_until: Option<PathBuf>) -> Self {
        let Some(path) = hold_until else {
            return Self::spawn(command, Some(stdin));
        };
        let mut process = Self::spawn(command.stdin(Stdio::piped()), None);
        if let Some(mut input) = process.child.stdin.take() {
            thread::spawn(move || {
                let _ = input.write_all(&stdin);
                let start = Instant::now();
                while !path.exists() && start.elapsed() < START {
                    thread::sleep(Duration::from_millis(20));
                }
            });
        }
        process
    }

    fn spawn(command: &mut Command, stdin: Option<Vec<u8>>) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("process starts");
        if let Some(stdin) = stdin {
            let mut input = child.stdin.take().expect("stdin");
            thread::spawn(move || {
                let _ = input.write_all(&stdin);
            });
        }
        let mut out = child.stdout.take().expect("stdout");
        let mut err = child.stderr.take().expect("stderr");
        Self {
            child,
            held: None,
            stdout: Some(thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = out.read_to_end(&mut bytes);
                bytes
            })),
            stderr: Some(thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = err.read_to_end(&mut bytes);
                bytes
            })),
        }
    }

    /// Waits for the process to exit, up to the deadline, then stops it,
    /// and returns its exit code (-1 when stopped) and outputs.
    fn finish(mut self) -> (i32, Vec<u8>, Vec<u8>) {
        drop(self.held.take());
        let start = Instant::now();
        let code = loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                break status.code().unwrap_or(-1);
            }
            if start.elapsed() > DEADLINE {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break -1;
            }
            thread::sleep(Duration::from_millis(10));
        };
        let out = self
            .stdout
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let err = self
            .stderr
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        (code, out, err)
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

/// A free loopback port.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listens");
    listener.local_addr().expect("address").port()
}

/// One client run of a case: its options, its stdin, and a file whose
/// appearance in the case's folder ends its stdin, for a client that must
/// stay connected until it has saved its session.
#[derive(Clone, Debug)]
struct Client {
    args: Vec<String>,
    stdin: Vec<u8>,
    hold_until: Option<&'static str>,
}

/// One case: the server's options, and each client run against it in
/// turn.
#[derive(Clone, Debug)]
struct Case {
    name: String,
    server: Vec<String>,
    clients: Vec<Client>,
    /// Whether oxi-ssl plays the client too, or only the server, for a
    /// case whose client options oxi-ssl leaves pending.
    both: bool,
    /// Whether the server runs at all: a failed connect has none.
    listening: bool,
}

impl Case {
    fn new(name: &str, server: Vec<String>, client: Vec<String>, stdin: &[u8]) -> Self {
        Self {
            name: name.to_string(),
            server,
            clients: vec![Client {
                args: client,
                stdin: stdin.to_vec(),
                hold_until: None,
            }],
            both: true,
            listening: true,
        }
    }
}

/// What one run of a case gave.
#[derive(Clone, Debug, Default)]
struct Run {
    client_codes: Vec<i32>,
    client_out: Vec<u8>,
    client_err: String,
    server_code: i32,
    server_out: Vec<u8>,
    server_err: String,
    client_keylog: Vec<String>,
    server_keylog: Vec<String>,
}

/// The lines of a key log, without comments, sorted.
fn keylog(path: &Path) -> Vec<String> {
    let mut lines: Vec<String> = fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(str::to_string)
        .collect();
    lines.sort();
    lines
}

/// The lines of `ours` and `oracle` that differ, by a longest common
/// subsequence: `+` for ours alone, `-` for the oracle's alone.
fn diff(ours: &str, oracle: &str) -> String {
    let a: Vec<&str> = ours.lines().collect();
    let b: Vec<&str> = oracle.lines().collect();
    let mut table = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            table[i][j] = if a[i] == b[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = String::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < b.len() && (i == a.len() || table[i][j + 1] >= table[i + 1][j]) {
            out.push_str(&format!(
                "    - {}\n",
                b[j].chars().take(160).collect::<String>()
            ));
            j += 1;
        } else {
            out.push_str(&format!(
                "    + {}\n",
                a[i].chars().take(160).collect::<String>()
            ));
            i += 1;
        }
    }
    out
}

/// The labels of key log lines, sorted.
fn labels(lines: &[String]) -> Vec<String> {
    let mut labels: Vec<String> = lines
        .iter()
        .filter_map(|line| line.split(' ').next().map(str::to_string))
        .collect();
    labels.sort();
    labels
}

/// Text without the oracle's error-stack lines.
fn readable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|line| {
            let mut parts = line.splitn(3, ':');
            let thread = parts.next().unwrap_or_default();
            !(parts.next() == Some("error")
                && !thread.is_empty()
                && thread.chars().all(|c| c.is_ascii_hexdigit()))
        })
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Runs `case` with `server` and `client` as the binaries.
fn run(case: &Case, server: &Path, client: &Path, dir: &Path, tag: &str) -> Run {
    let port = if case.listening { free_port() } else { 1 };
    let server_log = dir.join(format!(
        "{}.{tag}.server.keylog",
        case.name.replace('/', "_")
    ));
    let client_log = dir.join(format!(
        "{}.{tag}.client.keylog",
        case.name.replace('/', "_")
    ));
    let _ = fs::remove_file(&server_log);
    let _ = fs::remove_file(&client_log);
    let server_process = case.listening.then(|| {
        let mut command = command(server);
        command
            .current_dir(dir)
            .args(["s_server", "-accept", &format!("127.0.0.1:{port}")])
            .args(["-naccept", &case.clients.len().to_string()])
            .arg("-keylogfile")
            .arg(&server_log)
            .args(&case.server);
        Process::server(command)
    });
    let mut result = Run::default();
    for client_run in &case.clients {
        let (args, stdin) = (&client_run.args, &client_run.stdin);
        if let Some(file) = client_run.hold_until {
            let _ = fs::remove_file(dir.join(file));
        }
        let start = Instant::now();
        let (code, out, err) = loop {
            let mut command = command(client);
            command
                .current_dir(dir)
                .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
                .arg("-keylogfile")
                .arg(&client_log)
                .args(args);
            let hold = client_run.hold_until.map(|file| dir.join(file));
            let (code, out, err) = Process::client(&mut command, stdin.clone(), hold).finish();
            // Any errno: ECONNREFUSED is 111 on Linux, 61 on macOS, 10061 on Windows.
            let refused = String::from_utf8_lossy(&err).contains("connect:errno=");
            if case.listening && refused && start.elapsed() < START {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            break (code, out, err);
        };
        result.client_codes.push(code);
        result.client_out.extend(out);
        result.client_err.push_str(&readable(&err));
    }
    if let Some(process) = server_process {
        let (code, out, err) = process.finish();
        result.server_code = code;
        result.server_out = out;
        result.server_err = readable(&err);
    }
    result.client_keylog = keylog(&client_log);
    result.server_keylog = keylog(&server_log);
    result
}

/// A difference found, for the report.
#[derive(Debug)]
struct Found {
    case: Case,
    role: Role,
    part: Part,
    detail: String,
}

/// Whether `DIFFERENCES` lists a difference.
fn listed(case: &Case, role: Role, part: Part) -> bool {
    DIFFERENCES.iter().any(|(name, r, p, _)| {
        *r == role
            && *p == part
            && match name.strip_suffix('*') {
                _ if *name == UNPINNED => !case.pins_suite(),
                Some(prefix) => case.name.starts_with(prefix),
                None => *name == case.name,
            }
    })
}

impl Case {
    /// Whether an option of either side pins the suite.
    fn pins_suite(&self) -> bool {
        let pins = |args: &[String]| {
            args.iter()
                .any(|arg| arg == "-cipher" || arg == "-ciphersuites")
        };
        pins(&self.server) || self.clients.iter().any(|client| pins(&client.args))
    }
}

/// The `Ciphersuite:` lines of a stream, and its other lines.
fn split_suite(text: &str) -> (String, String) {
    let (suite, rest): (Vec<&str>, Vec<&str>) = text
        .lines()
        .partition(|line| line.starts_with("Ciphersuite: "));
    let join = |lines: Vec<&str>| lines.iter().map(|line| format!("{line}\n")).collect();
    (join(suite), join(rest))
}

/// The counts a test reports: cases run and compared per pairing.
#[derive(Default)]
struct Tally {
    runs: usize,
    compared: BTreeMap<Role, usize>,
    found: Vec<Found>,
    handshakes: BTreeMap<Role, usize>,
}

impl Tally {
    fn compare(&mut self, case: &Case, role: Role, reference: &Run, ours: &Run) {
        *self.compared.entry(role).or_default() += 1;
        let mut check = |part: Part, same: bool, detail: String| {
            if !same {
                self.found.push(Found {
                    case: case.clone(),
                    role,
                    part,
                    detail,
                });
            }
        };
        match role {
            Role::Client => {
                check(
                    Part::Code,
                    ours.client_codes == reference.client_codes,
                    format!("{:?} vs {:?}", ours.client_codes, reference.client_codes),
                );
                let (ours_suite, ours_err) = split_suite(&ours.client_err);
                let (oracle_suite, oracle_err) = split_suite(&reference.client_err);
                check(
                    Part::Suite,
                    ours_suite == oracle_suite,
                    diff(&ours_suite, &oracle_suite),
                );
                check(
                    Part::Stderr,
                    ours_err == oracle_err,
                    diff(&ours_err, &oracle_err),
                );
                check(
                    Part::Stdout,
                    ours.client_out == reference.client_out,
                    format!(
                        "{} bytes vs {} bytes",
                        ours.client_out.len(),
                        reference.client_out.len()
                    ),
                );
            }
            Role::Server => {
                check(
                    Part::Code,
                    ours.server_code == reference.server_code,
                    format!("{} vs {}", ours.server_code, reference.server_code),
                );
                let (ours_suite, ours_err) = split_suite(&ours.server_err);
                let (oracle_suite, oracle_err) = split_suite(&reference.server_err);
                check(
                    Part::Suite,
                    ours_suite == oracle_suite,
                    diff(&ours_suite, &oracle_suite),
                );
                check(
                    Part::Stderr,
                    ours_err == oracle_err,
                    diff(&ours_err, &oracle_err),
                );
                check(
                    Part::Stdout,
                    ours.server_out == reference.server_out,
                    diff(
                        &String::from_utf8_lossy(&ours.server_out),
                        &String::from_utf8_lossy(&reference.server_out),
                    ),
                );
            }
        }
        // The two sides log the same lines, or, where the oracle's sides
        // log different ones too (a handshake one side ended early, or an
        // RSA key exchange, whose client alone logs `RSA`), the same labels
        // as the oracle's on each side.
        let same = if ours.client_keylog == ours.server_keylog {
            true
        } else if reference.client_keylog == reference.server_keylog {
            false
        } else {
            labels(&ours.client_keylog) == labels(&reference.client_keylog)
                && labels(&ours.server_keylog) == labels(&reference.server_keylog)
        };
        check(
            Part::Keylog,
            same,
            format!(
                "client {:?}, server {:?}; oracle's client {:?}, server {:?}",
                labels(&ours.client_keylog),
                labels(&ours.server_keylog),
                labels(&reference.client_keylog),
                labels(&reference.server_keylog)
            ),
        );
        if ours.client_codes.iter().all(|&code| code == 0) && !ours.client_keylog.is_empty() {
            *self.handshakes.entry(role).or_default() += ours.client_codes.len();
        }
    }

    /// Prints the report and fails on any difference not listed.
    fn report(self, test: &str, oracle: &Oracle) {
        eprintln!(
            "{test} {}: {} runs; compared as client {}, as server {}; sessions completed as client {}, as server {}",
            oracle.version,
            self.runs,
            self.compared.get(&Role::Client).copied().unwrap_or(0),
            self.compared.get(&Role::Server).copied().unwrap_or(0),
            self.handshakes.get(&Role::Client).copied().unwrap_or(0),
            self.handshakes.get(&Role::Server).copied().unwrap_or(0),
        );
        // The parity target is 4.1 (ADR 0005): another oracle must give
        // the same exit codes and key logs, and its other output is
        // reported.
        let strict = oracle.at_least(4, 1);
        let mut unlisted = Vec::new();
        for found in &self.found {
            let printed = matches!(found.part, Part::Suite | Part::Stderr | Part::Stdout);
            let known = listed(&found.case, found.role, found.part) || (printed && !strict);
            eprintln!(
                "  {} {:?} {:?}: {}",
                if listed(&found.case, found.role, found.part) {
                    "listed"
                } else if known {
                    "other"
                } else {
                    "DIFFERS"
                },
                found.role,
                found.part,
                found.case.name
            );
            if !known {
                eprintln!("{}", found.detail);
                unlisted.push(format!(
                    "{} {:?} {:?}",
                    found.case.name, found.role, found.part
                ));
            }
        }
        assert!(
            unlisted.is_empty(),
            "{test} {}: differences not in DIFFERENCES: {unlisted:?}",
            oracle.version
        );
    }
}

/// Runs every case against every oracle in both pairings.
fn matrix(test: &str, cases: &[Case]) {
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let ours = oxi_ssl();
    for oracle in &found {
        let dir = scratch(test, oracle);
        let mut tally = Tally::default();
        for case in cases {
            let reference = run(case, &oracle.path, &oracle.path, &dir, "oracle");
            tally.runs += 1;
            if case.both {
                let client = run(case, &oracle.path, ours, &dir, "client");
                tally.runs += 1;
                tally.compare(case, Role::Client, &reference, &client);
            }
            let server = run(case, ours, &oracle.path, &dir, "server");
            tally.runs += 1;
            tally.compare(case, Role::Server, &reference, &server);
        }
        tally.report(test, oracle);
    }
}

/// `ping\n`, sent before stdin ends, which closes the client.
const PING: &[u8] = b"ping\n";

#[test]
fn every_tls13_group_and_suite() {
    let mut cases = Vec::new();
    for group in [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024",
        "x25519",
        "x448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
    ] {
        let mut server = identity("mldsa65");
        server.extend(strings(&["-brief", "-tls1_3", "-groups", group]));
        let mut client = trusting("mldsa65");
        client.extend(strings(&["-brief", "-tls1_3", "-groups", group]));
        cases.push(Case::new(&format!("group/{group}"), server, client, PING));
    }
    for suite in [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ] {
        let mut server = identity("mldsa65");
        server.extend(strings(&["-brief", "-tls1_3", "-ciphersuites", suite]));
        let mut client = trusting("mldsa65");
        client.extend(strings(&["-brief", "-ciphersuites", suite]));
        cases.push(Case::new(&format!("suite/{suite}"), server, client, PING));
    }
    matrix("every_tls13_group_and_suite", &cases);
}

#[test]
fn every_tls12_suite() {
    let mut cases = Vec::new();
    for &suite in Tls12CipherSuite::ALL {
        let name = suite.openssl_name();
        let cipher = if name.ends_with("CCM8") {
            format!("{name}:@SECLEVEL=0")
        } else {
            name.to_string()
        };
        let kx = suite.key_exchange();
        // The TLS library's server needs a certificate, so the PSK suites
        // are served with one too; `-cipher` keeps them to the suite.
        let (mut server, mut client) = if kx.uses_psk() && !name.starts_with("RSA-PSK") {
            (identity("ecdsa_secp256r1_sha256"), Vec::new())
        } else if name.contains("ECDSA") {
            (
                identity("ecdsa_secp256r1_sha256"),
                trusting("ecdsa_secp256r1_sha256"),
            )
        } else {
            (identity("rsa_pss_rsae"), trusting("rsa_pss_rsae"))
        };
        if kx.uses_psk() {
            server.extend(strings(&["-psk", PSK]));
            client.extend(strings(&["-psk", PSK]));
        }
        server.extend(strings(&["-brief", "-tls1_2", "-cipher", &cipher]));
        client.extend(strings(&["-brief", "-tls1_2", "-cipher", &cipher]));
        cases.push(Case::new(&format!("tls12/{name}"), server, client, PING));
    }
    matrix("every_tls12_suite", &cases);
}

#[test]
fn certificates_client_auth_alpn_and_sni() {
    let mut cases = Vec::new();
    for (key, versions) in [
        ("mldsa65", &["-tls1_3"][..]),
        ("ecdsa_secp256r1_sha256", &["-tls1_3", "-tls1_2"][..]),
        ("ed25519", &["-tls1_3", "-tls1_2"][..]),
        ("rsa_pss_rsae", &["-tls1_3", "-tls1_2"][..]),
    ] {
        for version in versions {
            let mut server = identity(key);
            server.extend(strings(&["-brief", version]));
            let mut client = trusting(key);
            client.extend(strings(&["-brief", "-verify_hostname", "localhost"]));
            cases.push(Case::new(
                &format!("cert/{key}{version}"),
                server,
                client,
                PING,
            ));
        }
    }
    // Client authentication: an ML-DSA chain in TLS 1.3, ECDSA in TLS 1.2.
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_3", "-Verify", "2", "-CAfile"]));
    server.push(fixture("chain/root.pem"));
    let mut client = trusting("ecdsa_secp256r1_sha256");
    client.extend(strings(&["-brief", "-cert"]));
    client.extend([
        fixture("chain/leaf.pem"),
        "-cert_chain".into(),
        fixture("chain/intermediate.pem"),
        "-key".into(),
        fixture("chain/leaf.key"),
    ]);
    cases.push(Case::new("client-auth/tls1_3", server, client, PING));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_2", "-Verify", "1", "-CAfile"]));
    server.push(fixture("self/ed25519.pem"));
    let mut client = trusting("ecdsa_secp256r1_sha256");
    client.extend(strings(&["-brief"]));
    client.extend(identity("ed25519"));
    cases.push(Case::new("client-auth/tls1_2", server, client, PING));
    // A client with no certificate, which -Verify refuses.
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_3", "-Verify", "1"]));
    let mut client = trusting("ecdsa_secp256r1_sha256");
    client.extend(strings(&["-brief"]));
    cases.push(Case::new("client-auth/missing", server, client, PING));
    for version in ["-tls1_3", "-tls1_2"] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", version, "-alpn", "h2,http/1.1"]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", "-alpn", "http/1.1,h2"]));
        cases.push(Case::new(&format!("alpn{version}"), server, client, PING));
        for name in ["localhost", "other.example"] {
            let mut server = identity("ecdsa_secp256r1_sha256");
            server.extend(strings(&[
                "-brief",
                version,
                "-servername",
                "localhost",
                "-cert2",
            ]));
            server.extend([
                fixture("self/ed25519.pem"),
                "-key2".into(),
                fixture("self/ed25519.key"),
            ]);
            let client = strings(&["-brief", "-servername", name]);
            cases.push(Case::new(
                &format!("sni{version}/{name}"),
                server,
                client,
                PING,
            ));
        }
    }
    matrix("certificates_client_auth_alpn_and_sni", &cases);
}

#[test]
fn resumption_psk_and_early_data() {
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", version]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", "-reconnect"]));
        let mut case = Case::new(&format!("reconnect{version}"), server, client, PING);
        case.clients.truncate(1);
        cases.push(case.with_connections(6));
        // A session file, which only the oracle's client writes.
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", version]));
        let mut first = trusting("ecdsa_secp256r1_sha256");
        first.extend(strings(&["-brief", "-sess_out", "session.pem"]));
        let mut second = trusting("ecdsa_secp256r1_sha256");
        second.extend(strings(&["-brief", "-sess_in", "session.pem"]));
        cases.push(Case {
            name: format!("sess{version}"),
            server,
            clients: vec![
                Client {
                    args: first,
                    stdin: PING.to_vec(),
                    hold_until: Some("session.pem"),
                },
                Client {
                    args: second,
                    stdin: PING.to_vec(),
                    hold_until: None,
                },
            ],
            both: false,
            listening: true,
        });
    }
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&[
        "-brief",
        "-tls1_2",
        "-psk",
        PSK,
        "-psk_hint",
        "hint",
    ]));
    let client = strings(&["-brief", "-tls1_2", "-psk", PSK]);
    cases.push(Case::new("psk/tls1_2", server, client, PING));
    // 0-RTT data, taken and refused.
    fs::write(early_file(), b"early data\n").expect("early data file");
    for (name, extra) in [("early/taken", "-early_data"), ("early/refused", "")] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", "-tls1_3"]));
        if !extra.is_empty() {
            server.push(extra.into());
        }
        let mut first = trusting("ecdsa_secp256r1_sha256");
        first.extend(strings(&["-brief", "-sess_out", "early-session.pem"]));
        let mut second = trusting("ecdsa_secp256r1_sha256");
        second.extend(strings(&[
            "-brief",
            "-sess_in",
            "early-session.pem",
            "-early_data",
        ]));
        second.push(early_file().to_str().expect("utf-8").to_string());
        cases.push(Case {
            name: name.to_string(),
            server,
            clients: vec![
                Client {
                    args: first,
                    stdin: PING.to_vec(),
                    hold_until: Some("early-session.pem"),
                },
                Client {
                    args: second,
                    stdin: PING.to_vec(),
                    hold_until: None,
                },
            ],
            both: false,
            listening: true,
        });
    }
    matrix("resumption_psk_and_early_data", &cases);
}

fn early_file() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli_s_client_server-early.txt")
}

impl Case {
    /// The server takes `connections` connections from the one client.
    fn with_connections(mut self, connections: usize) -> Self {
        self.server
            .extend(strings(&["-naccept", &connections.to_string()]));
        self
    }
}

#[test]
fn refusals_alerts_and_a_failed_connect() {
    let mut cases = Vec::new();
    for (bad, extra) in [
        ("bad/unknown-ca", ""),
        ("bad/expired", ""),
        ("bad/wrong-host", "localhost"),
    ] {
        let server = strings(&[
            "-brief",
            "-cert",
            &fixture(&format!("{bad}.pem")),
            "-key",
            &fixture(&format!("{bad}.key")),
        ]);
        let mut client = strings(&[
            "-brief",
            "-verify_return_error",
            "-CAfile",
            &fixture("chain/root.pem"),
        ]);
        if !extra.is_empty() {
            client.extend(strings(&["-verify_hostname", extra]));
        }
        cases.push(Case::new(
            &format!("refused/{bad}"),
            server,
            client.clone(),
            PING,
        ));
        client.retain(|arg| arg != "-verify_return_error");
        cases.push(Case::new(
            &format!("reported/{bad}"),
            strings(&[
                "-brief",
                "-cert",
                &fixture(&format!("{bad}.pem")),
                "-key",
                &fixture(&format!("{bad}.key")),
            ]),
            client,
            PING,
        ));
    }
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_2"]));
    cases.push(Case::new(
        "alert/protocol_version",
        server,
        strings(&["-brief", "-tls1_3"]),
        PING,
    ));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&[
        "-brief",
        "-tls1_2",
        "-cipher",
        "AES128-GCM-SHA256",
    ]));
    cases.push(Case::new(
        "alert/handshake_failure",
        server,
        strings(&[
            "-brief",
            "-tls1_2",
            "-cipher",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
        ]),
        PING,
    ));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-alpn", "h2"]));
    cases.push(Case::new(
        "alert/no_application_protocol",
        server,
        strings(&["-brief", "-alpn", "http/1.1"]),
        PING,
    ));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_3", "-groups", "x448"]));
    cases.push(Case::new(
        "alert/no_shared_group",
        server,
        strings(&["-brief", "-groups", "secp256r1"]),
        PING,
    ));
    let mut failed = Case::new("connect/refused", Vec::new(), strings(&["-brief"]), PING);
    failed.listening = false;
    cases.push(failed);
    let mut failed = Case::new("connect/refused-full", Vec::new(), Vec::new(), PING);
    failed.listening = false;
    cases.push(failed);
    matrix("refusals_alerts_and_a_failed_connect", &cases);
}

/// A mebibyte of text lines, ended with the `CLOSE` line `-rev` stops at.
fn mebibyte() -> Vec<u8> {
    let mut data = Vec::with_capacity((1 << 20) + 64);
    let mut n = 0u32;
    while data.len() < 1 << 20 {
        data.extend(
            format!("line {n:07} of the mebibyte, padded to sixty-four bytes......\n").bytes(),
        );
        n += 1;
    }
    data.extend(b"CLOSE\n");
    data
}

#[test]
fn a_mebibyte_each_way() {
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", "-rev", version]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", "-ign_eof"]));
        cases.push(Case::new(
            &format!("mebibyte{version}"),
            server,
            client,
            &mebibyte(),
        ));
    }
    matrix("a_mebibyte_each_way", &cases);
}

#[test]
fn full_output() {
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-www", version]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-ign_eof"]));
        cases.push(Case::new(
            &format!("full{version}"),
            server,
            client,
            b"GET / HTTP/1.0\r\n\r\n",
        ));
    }
    matrix("full_output", &cases);
}
