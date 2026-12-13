//! Every line of `rust/app-cases/pending.jsonl`, run through `oxi-ssl` and
//! each `openssl` oracle live, to keep the pending list true.
//!
//! A pending line is a command line whose answer from oxi-ssl differs from
//! the oracle's for the reason its `why` gives. When a line stops differing,
//! the reason no longer holds: the line belongs in `cases.jsonl`, or its
//! reason needs refreshing. Against a 4.1 oracle, the parity target, this
//! test fails on every line that now agrees, unless [`AGREES`] lists it with
//! why it agrees live and still cannot be a recorded case. It fails too on
//! a line [`AGREES`] lists that differs. Against any other oracle the
//! agreement is counted and printed under `--nocapture`.
//!
//! A run compares the exit status, stdout, stderr without the oracle's
//! error-stack lines, and every file the run wrote in its folder. Each run
//! gets a fresh folder holding the corpus fixtures its line names
//! (`keys/`, `x509/`, and the rest) and the line's `files`, with no OpenSSL
//! configuration. Each `s_server` run listens on a port of its own, which
//! the runner picks and gives it with `-accept`, so no other program on the
//! default port 4433 and no other run can take it: a run that prints a line
//! starting `ACCEPT` is a server that started, stopped there, and only its
//! stdout is compared. A line where either side still could not take its
//! port is skipped, with a `SKIP` line.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl_conformance::{BUILD_DEADLINE, CommandDeadline, Oracle, oracles};

/// Pending lines that agree with 4.1.1 when run live, by name (a trailing
/// `*` matches a prefix), with why each stays pending.
const AGREES: &[(&str, &str)] = &[
    ("x509-req-missing", STACK_FIRST),
    ("x509-req-certificate", STACK_FIRST),
    ("x509-new-subj-too-long", STACK_FIRST),
    ("x509-new-subj-illegal", STACK_FIRST),
    ("x509-req-ca-der", STACK_FIRST),
    ("x509-req-in-dev-zero", STACK_FIRST),
    ("x509-req-in-folder", STACK_FIRST),
    ("req-in-missing", STACK_FIRST),
    ("req-in-dir", STACK_FIRST),
    ("req-in-der-as-pem", STACK_FIRST),
    ("req-in-key", STACK_FIRST),
    ("req-subj-toolong", STACK_FIRST),
    ("ocsp-index-missing", STACK_FIRST),
    ("ocsp-index-missing-out", STACK_FIRST),
    ("req-addext-config-error", STACK_INLINE),
    ("req-addext-config-variable", STACK_INLINE),
    ("genpkey-rand-missing", STACK_BETWEEN),
    ("genpkey-writerand-provider-*", STACK_BETWEEN),
    ("pkeyutl-rand-missing", STACK_BETWEEN),
    ("pkeyutl-writerand-provider-bogus", STACK_BETWEEN),
    ("dgst-rand-two-missing", STACK_BETWEEN),
    ("verify-propquery-two-targets*", STACK_BETWEEN),
    ("ocsp-propquery-rsigner", STACK_BETWEEN),
    ("ocsp-providers-base", STACK_BETWEEN),
];

const STACK_FIRST: &str = "the oracle prints its error stack before its own line, which the corpus normalizers cannot take apart; with the stack dropped, as this test drops it, both print the same line";
const STACK_BETWEEN: &str = "the oracle prints its error stack between two of its own lines, which the corpus normalizers cannot take apart; with the stack dropped, as this test drops it, both print the same lines";
const STACK_INLINE: &str = "the oracle prints its error stack on the same line as its own message, which the corpus normalizers cannot take apart; with the stack cut off, as this test cuts it, both print the same line";

/// How long a run goes on before it is stopped and counted as still
/// running: the oracle generates the 16,385-bit RSA key oxi-ssl refuses at
/// once, which takes it many minutes.
const DEADLINE: Duration = Duration::from_secs(60);

const THREADS: usize = 4;

/// The empty configuration file every run reads, as the corpus is
/// recorded with no configuration.
const NO_CONFIG: &str = ".empty.cnf";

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
            .status_within(BUILD_DEADLINE)
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rust")
        .join("app-cases")
}

/// A JSON value, as far as the corpus files use JSON.
#[derive(Debug, PartialEq)]
enum Json {
    Str(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
    Other,
}

impl Json {
    fn parse(text: &str) -> Option<Self> {
        let mut chars = text.chars().peekable();
        let value = Self::value(&mut chars)?;
        skip_space(&mut chars);
        chars.peek().is_none().then_some(value)
    }

    fn value(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<Self> {
        skip_space(chars);
        match chars.peek()? {
            '"' => Self::string(chars).map(Self::Str),
            '[' => {
                chars.next();
                let mut items = Vec::new();
                loop {
                    skip_space(chars);
                    if chars.peek() == Some(&']') {
                        chars.next();
                        return Some(Self::List(items));
                    }
                    items.push(Self::value(chars)?);
                    skip_space(chars);
                    match chars.next()? {
                        ',' => {}
                        ']' => return Some(Self::List(items)),
                        _ => return None,
                    }
                }
            }
            '{' => {
                chars.next();
                let mut fields = Vec::new();
                loop {
                    skip_space(chars);
                    if chars.peek() == Some(&'}') {
                        chars.next();
                        return Some(Self::Object(fields));
                    }
                    let key = Self::string(chars)?;
                    skip_space(chars);
                    (chars.next()? == ':').then_some(())?;
                    fields.push((key, Self::value(chars)?));
                    skip_space(chars);
                    match chars.next()? {
                        ',' => {}
                        '}' => return Some(Self::Object(fields)),
                        _ => return None,
                    }
                }
            }
            _ => {
                while chars
                    .peek()
                    .is_some_and(|c| !matches!(c, ',' | ']' | '}') && !c.is_whitespace())
                {
                    chars.next();
                }
                Some(Self::Other)
            }
        }
    }

    fn string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
        (chars.next()? == '"').then_some(())?;
        let mut out = String::new();
        loop {
            match chars.next()? {
                '"' => return Some(out),
                '\\' => match chars.next()? {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'u' => {
                        let unit = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| {
                            let hex: String = chars.by_ref().take(4).collect();
                            u32::from_str_radix(&hex, 16).ok()
                        };
                        let high = unit(chars)?;
                        let code = if (0xd800..0xdc00).contains(&high) {
                            (chars.next()? == '\\' && chars.next()? == 'u').then_some(())?;
                            let low = unit(chars)?;
                            0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00)
                        } else {
                            high
                        };
                        out.push(char::from_u32(code)?);
                    }
                    other => out.push(other),
                },
                c => out.push(c),
            }
        }
    }

    fn field(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            Self::Str(text) => Some(text),
            _ => None,
        }
    }
}

fn skip_space(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars.peek().is_some_and(|c| c.is_whitespace()) {
        chars.next();
    }
}

/// One pending line.
#[derive(Debug)]
struct Line {
    name: String,
    args: Vec<String>,
    stdin: Vec<u8>,
    files: Vec<(String, Vec<u8>)>,
    /// The corpus fixture folders the line names.
    fixtures: Vec<String>,
    why: String,
}

impl Line {
    /// Whether the line starts a TLS client or server, which may print
    /// `ACCEPT` and go on running.
    fn networked(&self) -> bool {
        matches!(
            self.args.first().map(String::as_str),
            Some("s_server" | "s_client")
        )
    }

    /// The arguments a run takes: an `s_server` line that names no address
    /// of its own gets `-accept` and a free port after the command name.
    fn arguments(&self) -> Vec<String> {
        let mut args = self.args.clone();
        let addressed = args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-accept" | "-port" | "-unix" | "-help"));
        if self
            .args
            .first()
            .is_some_and(|command| command == "s_server")
            && !addressed
        {
            args.splice(1..1, ["-accept".to_string(), free_port().to_string()]);
        }
        args
    }
}

/// A loopback port no program listens on now, from the system's ephemeral
/// range: bound, read, and let go.
fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .unwrap_or_else(|err| panic!("no free port: {err}"))
}

/// Every line of `pending.jsonl`.
fn pending() -> Vec<Line> {
    let path = corpus().join("pending.jsonl");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let fixtures: Vec<String> = fs::read_dir(corpus().join("files"))
        .unwrap_or_else(|err| panic!("{}: {err}", corpus().display()))
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, raw)| {
            let json =
                Json::parse(raw).unwrap_or_else(|| panic!("pending.jsonl:{}: not JSON", index + 1));
            let text = |key: &str| json.field(key).and_then(Json::text).map(str::to_string);
            let args = match json.field("args") {
                Some(Json::List(items)) => items
                    .iter()
                    .map(|item| item.text().unwrap_or_default().to_string())
                    .collect(),
                _ => panic!("pending.jsonl:{}: no args", index + 1),
            };
            let files = match json.field("files") {
                Some(Json::Object(fields)) => fields
                    .iter()
                    .map(|(name, body)| {
                        (
                            name.clone(),
                            body.text().unwrap_or_default().as_bytes().to_vec(),
                        )
                    })
                    .collect(),
                _ => Vec::new(),
            };
            Line {
                name: text("name")
                    .unwrap_or_else(|| panic!("pending.jsonl:{}: no name", index + 1)),
                fixtures: fixtures
                    .iter()
                    .filter(|folder| raw.contains(&format!("{folder}/")))
                    .cloned()
                    .collect(),
                args,
                stdin: text("stdin").unwrap_or_default().into_bytes(),
                files,
                why: text("why").unwrap_or_default(),
            }
        })
        .collect()
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ending {
    Exit(Option<i32>),
    /// A server printed `ACCEPT` and was stopped there.
    Serving,
    /// It ran past [`DEADLINE`] and was stopped.
    Running,
}

/// What one run printed and wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Printed {
    ending: Ending,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    files: BTreeMap<String, Vec<u8>>,
}

impl Printed {
    /// Whether the two runs agree. A run that was stopped is compared by
    /// what it printed on stdout, since its stderr was still being written.
    fn agrees_with(&self, other: &Self) -> bool {
        let exited = matches!(self.ending, Ending::Exit(_));
        self.ending == other.ending
            && self.stdout == other.stdout
            && self.files == other.files
            && (!exited || self.stderr == other.stderr)
    }

    /// Whether the run could not listen because the port was taken.
    fn port_taken(&self) -> bool {
        String::from_utf8_lossy(&self.stderr)
            .to_ascii_lowercase()
            .contains("address already in use")
    }

    fn show(&self) -> String {
        format!(
            "{:?} | out: {} | err: {} | files: {:?}",
            self.ending,
            String::from_utf8_lossy(&self.stdout).replace('\n', "|"),
            String::from_utf8_lossy(&self.stderr).replace('\n', "|"),
            self.files.keys().collect::<Vec<_>>()
        )
    }
}

/// Where an error-stack line (`<hex>:error:`) starts in `line`, if
/// anywhere: at its start, or after the text of a message the oracle did
/// not end with a newline.
fn stack_start(line: &[u8]) -> Option<usize> {
    let end = line.windows(7).position(|window| window == b":error:")?;
    let start = line[..end]
        .iter()
        .rposition(|byte| !byte.is_ascii_hexdigit())
        .map_or(0, |last| last + 1);
    (end - start >= 8).then_some(start)
}

/// `bytes` without the oracle's error-stack lines; a line whose stack
/// starts after a message keeps the message and its newline.
fn without_stack(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        match stack_start(line) {
            Some(0) => {}
            Some(start) => {
                out.extend_from_slice(&line[..start]);
                out.push(b'\n');
            }
            None => out.extend_from_slice(line),
        }
    }
    out
}

static SERIAL_DIR: AtomicUsize = AtomicUsize::new(0);

/// A fresh folder holding the fixtures and files `line` names and the
/// empty configuration file.
fn folder(line: &Line) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_pending")
        .join(SERIAL_DIR.fetch_add(1, Ordering::Relaxed).to_string());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    fs::write(dir.join(NO_CONFIG), b"").unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    for fixture in &line.fixtures {
        copy_tree(&corpus().join("files").join(fixture), &dir.join(fixture));
    }
    for (name, contents) in &line.files {
        let path = name
            .split('/')
            .fold(dir.clone(), |path, part| path.join(part));
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&path, contents).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    }
    dir
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap_or_else(|err| panic!("{}: {err}", to.display()));
    for entry in fs::read_dir(from).unwrap_or_else(|err| panic!("{}: {err}", from.display())) {
        let entry = entry.unwrap_or_else(|err| panic!("{}: {err}", from.display()));
        let path = entry.path();
        let target = to.join(entry.file_name());
        if path.is_dir() {
            copy_tree(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        }
    }
}

/// Reads `stream` into a buffer shared with the caller, until it ends.
fn drain(
    stream: Option<impl Read + Send + 'static>,
) -> (Arc<Mutex<Vec<u8>>>, thread::JoinHandle<()>) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&buffer);
    let handle = thread::spawn(move || {
        let Some(mut stream) = stream else {
            return;
        };
        let mut chunk = [0u8; 4096];
        while let Ok(read) = stream.read(&mut chunk) {
            if read == 0 {
                break;
            }
            shared
                .lock()
                .expect("lock")
                .extend_from_slice(&chunk[..read]);
        }
    });
    (buffer, handle)
}

/// Waits for `child` to exit, or for a server to print a line starting
/// `ACCEPT`, which stops it; a child still running at the deadline is
/// stopped and counted as running.
fn finish(mut child: Child, line: &Line, binary: &Path) -> (Ending, Vec<u8>, Vec<u8>) {
    oxi_ssl_conformance::send_input(&mut child, &line.stdin);
    let (stdout, out_reader) = drain(child.stdout.take());
    let (stderr, err_reader) = drain(child.stderr.take());
    let started = Instant::now();
    let ending = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break Ending::Exit(status.code());
        }
        let serving = line.networked()
            && stdout
                .lock()
                .expect("lock")
                .split(|&byte| byte == b'\n')
                .any(|printed| printed.starts_with(b"ACCEPT"));
        if serving || started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            if serving {
                break Ending::Serving;
            }
            println!("{}: {} ran past {DEADLINE:?}", line.name, binary.display());
            break Ending::Running;
        }
        thread::sleep(Duration::from_millis(5));
    };
    let _ = out_reader.join();
    let _ = err_reader.join();
    let take = |buffer: Arc<Mutex<Vec<u8>>>| std::mem::take(&mut *buffer.lock().expect("lock"));
    (ending, take(stdout), take(stderr))
}

/// Runs `line` through `binary` in a fresh folder.
fn run(binary: &Path, line: &Line) -> Printed {
    let dir = folder(line);
    let before: Vec<_> = fs::read_dir(&dir)
        .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
        .unwrap_or_default();
    let child = Command::new(binary)
        .args(line.arguments())
        .current_dir(&dir)
        .env("OPENSSL_CONF", NO_CONFIG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    let (ending, stdout, stderr) = finish(child, line, binary);
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
        if !before.contains(&entry.file_name()) && entry.path().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            files.insert(name, fs::read(entry.path()).unwrap_or_default());
        }
    }
    let _ = fs::remove_dir_all(&dir);
    Printed {
        ending,
        stdout: without_stack(&stdout),
        stderr: without_stack(&stderr),
        files,
    }
}

/// Runs every line through `binary` on [`THREADS`] threads, a line whose
/// port was taken once more on another. Results come in the lines' order.
fn run_all(binary: &Path, lines: &[Line]) -> Vec<Printed> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(lines.len()));
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(line) = lines.get(index) else {
                        break;
                    };
                    let mut printed = run(binary, line);
                    if printed.port_taken() {
                        printed = run(binary, line);
                    }
                    results.lock().expect("lock").push((index, printed));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("lock");
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, printed)| printed).collect()
}

/// Whether `name` is what `pattern` names: itself, or with a trailing `*`
/// any name it starts.
fn named(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pattern,
    }
}

fn agrees_live(name: &str) -> Option<&'static str> {
    AGREES
        .iter()
        .find(|(pattern, _)| named(pattern, name))
        .map(|(_, why)| *why)
}

/// Compares every line against every oracle and returns the failures
/// against 4.1 oracles.
fn stale(lines: &[Line]) -> Vec<String> {
    let oracles: Vec<Oracle> = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP pending lines: no oracle (set OXI_SSL_ORACLES)");
        return Vec::new();
    }
    let ours = run_all(oxi_ssl(), lines);
    let mut failures = Vec::new();
    for oracle in &oracles {
        let theirs = run_all(&oracle.path, lines);
        let target = oracle.at_least(4, 1);
        let (mut agree, mut skipped) = (0, 0);
        for ((line, ours), theirs) in lines.iter().zip(&ours).zip(&theirs) {
            if ours.port_taken() || theirs.port_taken() {
                skipped += 1;
                println!("SKIP {}: the port was taken", line.name);
                continue;
            }
            let same = ours.agrees_with(theirs);
            agree += usize::from(same);
            if !target {
                continue;
            }
            match (same, agrees_live(&line.name)) {
                (true, None) => failures.push(format!(
                    "{}: no longer differs from {}, so its reason no longer holds: move it to cases.jsonl or give the reason it stays ({})\n  both: {}",
                    line.name,
                    release(oracle),
                    line.why,
                    ours.show()
                )),
                (false, Some(why)) => failures.push(format!(
                    "{}: listed as agreeing live ({why}) but differs:\n  oxi-ssl {}\n  {} {}",
                    line.name,
                    ours.show(),
                    release(oracle),
                    theirs.show()
                )),
                _ => {}
            }
        }
        println!(
            "pending: {agree} of {} lines agree with {}, {skipped} skipped",
            lines.len(),
            release(oracle)
        );
    }
    failures
}

fn release(oracle: &Oracle) -> String {
    let (major, minor, patch) = oracle.release;
    format!("{major}.{minor}.{patch}")
}

#[test]
fn every_pending_line_still_differs_as_its_reason_says() {
    let lines = pending();
    let failures = stale(&lines);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_line_agreeing_live_is_pending() {
    let lines = pending();
    let unknown: Vec<&str> = AGREES
        .iter()
        .map(|(pattern, _)| *pattern)
        .filter(|pattern| !lines.iter().any(|line| named(pattern, &line.name)))
        .collect();
    assert!(unknown.is_empty(), "{unknown:?}");
}

#[test]
fn every_pending_line_has_a_reason_and_a_name_of_its_own() {
    let lines = pending();
    let mut names: Vec<&str> = lines.iter().map(|line| line.name.as_str()).collect();
    names.sort_unstable();
    let count = names.len();
    names.dedup();
    let unexplained: Vec<&str> = lines
        .iter()
        .filter(|line| line.why.trim().is_empty())
        .map(|line| line.name.as_str())
        .collect();
    assert_eq!((names.len(), unexplained), (count, Vec::<&str>::new()));
}

/// Whether `why` cites the ruling that keeps its line pending: an ADR
/// (`ADR 0012`), a tier (`tier 4`), a roadmap row (`roadmap row 23`), or
/// `deliberate`, with or without a citation in parentheses, then a colon
/// and the ground (an RFC section, a recorded decision, or the reason's own
/// words).
fn cites_a_ruling(why: &str) -> bool {
    let followed = |word: &str, then: &dyn Fn(&str) -> bool| {
        why.match_indices(word)
            .any(|(at, _)| then(&why[at + word.len()..]))
    };
    let digits = |count: usize| {
        move |rest: &str| {
            let run = rest.bytes().take_while(u8::is_ascii_digit).count();
            run >= 1 && (count == 0 || run == count)
        }
    };
    let ground = |rest: &str| {
        let rest = match rest.strip_prefix(" (") {
            Some(cited) => match cited.find(')') {
                Some(end) if end > 0 => &cited[end + 1..],
                _ => return false,
            },
            None => rest,
        };
        rest.strip_prefix(": ")
            .is_some_and(|ground| ground.chars().any(char::is_alphanumeric))
    };
    followed("ADR ", &digits(4))
        || followed("tier ", &digits(1))
        || followed("Tier ", &digits(1))
        || followed("roadmap row ", &digits(0))
        || followed("deliberate", &ground)
}

#[test]
fn every_pending_reason_cites_its_ruling() {
    let uncited: Vec<String> = pending()
        .into_iter()
        .filter(|line| !cites_a_ruling(&line.why))
        .map(|line| format!("{}: {}", line.name, line.why))
        .collect();
    assert!(
        uncited.is_empty(),
        "{} reasons cite no ADR, tier, roadmap row, or deliberate ground:\n{}",
        uncited.len(),
        uncited.join("\n")
    );
}

#[test]
fn a_reason_cites_a_ruling_only_by_its_forms() {
    for cited in [
        "lists show what oxi-ssl has (ADR 0012)",
        "SM4 is tier 4",
        "Tier 3, done: random",
        "open (roadmap row 23)",
        "deliberate: RFC 5280 section 4.1.2.2 makes a serial number positive",
        "deliberate (ADR 0013): the oracle reads 0x-1",
        "deliberate (multi-prime RSA's decision): reversed primes",
    ] {
        assert!(cites_a_ruling(cited), "{cited}");
    }
    for uncited in [
        "RFC 5280 section 4.1.2.2 makes a serial number positive",
        "ADR 12 places it",
        "ADR 00123 places it",
        "tier four",
        "the roadmap's row",
        "roadmap row ",
        "deliberate",
        "deliberate:",
        "deliberate: ",
        "deliberately refused",
        "deliberate (): no citation",
        "deliberate (unclosed: ground",
        "by design: version prints its own lines",
    ] {
        assert!(!cites_a_ruling(uncited), "{uncited}");
    }
}

#[test]
fn the_json_reader_takes_what_the_pending_lines_hold() {
    let json = Json::parse(r#"{"a": ["x\"y", "é😀"], "b": {"c": "d\ne"}, "n": 1}"#);
    assert_eq!(
        json,
        Some(Json::Object(vec![
            (
                "a".to_string(),
                Json::List(vec![
                    Json::Str("x\"y".to_string()),
                    Json::Str("é😀".to_string())
                ])
            ),
            (
                "b".to_string(),
                Json::Object(vec![("c".to_string(), Json::Str("d\ne".to_string()))])
            ),
            ("n".to_string(), Json::Other),
        ]))
    );
    assert_eq!(Json::parse(r#"{"a": "b""#), None);
}
