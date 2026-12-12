//! Conformance suite for oxi-ssl.
//!
//! Two halves, both aimed at the parity target (docs/PARITY.md):
//! 1. Known-answer tests: NIST ACVP and CAVP, Project Wycheproof, C2SP, and RFC
//!    vectors, stored as `.kat` files under `vectors/` (see [`kat`]).
//! 2. Differential tests against real `openssl` binaries (the oracles).
//!
//! Beside them, the residue test (`tests/residue.rs`) reads a child
//! process's memory for secrets an operation left behind; its cases are in
//! [`residue`], which its child binary, `residue-child`, shares.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, ErrorKind, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The OpenSSL release line conformance is measured against, declared once
/// in the published facade.
pub use oxi_ssl::PARITY_TARGET;

/// A resolved `openssl` binary to test against.
#[derive(Debug, Clone)]
pub struct Oracle {
    /// The path or command name the binary runs by.
    pub path: PathBuf,
    /// Output of `openssl version`.
    pub version: String,
    /// The release number parsed from `version`, as (major, minor, patch).
    pub release: (u32, u32, u32),
}

impl Oracle {
    /// A [`Command`] that runs this oracle.
    pub fn command(&self) -> Command {
        Command::new(&self.path)
    }

    /// Whether this oracle's release is `major.minor` or newer.
    pub fn at_least(&self, major: u32, minor: u32) -> bool {
        (self.release.0, self.release.1) >= (major, minor)
    }
}

/// Every usable oracle.
///
/// `OXI_SSL_ORACLES` lists oracle binaries, separated like `PATH` entries,
/// or is `none` for no oracle at all. Without it, the oracle is `openssl` on
/// `PATH`. Differential tests run against each oracle and skip, saying so on
/// stderr, when the list is empty.
pub fn oracles() -> Vec<Oracle> {
    let candidates: Vec<PathBuf> = match std::env::var_os("OXI_SSL_ORACLES") {
        Some(list) if list == "none" => Vec::new(),
        Some(list) => std::env::split_paths(&list).collect(),
        None => vec![PathBuf::from(OsString::from("openssl"))],
    };
    candidates.into_iter().filter_map(probe).collect()
}

/// The first usable oracle, if any.
pub fn oracle() -> Option<Oracle> {
    oracles().into_iter().next()
}

/// Writes `input` to `child`'s piped stdin, then closes it.
///
/// A child may exit before it reads all its input, as `openssl enc` does
/// when it refuses a cipher, and then the write fails with a broken pipe.
/// That is not an error here: the child's exit status and output say what
/// it did.
///
/// # Panics
///
/// When the write fails any other way.
pub fn send_input(child: &mut Child, input: &[u8]) {
    if let Some(mut stdin) = child.stdin.take()
        && let Err(error) = stdin.write_all(input)
    {
        assert_eq!(
            error.kind(),
            ErrorKind::BrokenPipe,
            "writing the child's input: {error}"
        );
    }
}

/// How long one process a test starts may run before the test kills it
/// and fails: five minutes, so the slowest ML-DSA and SLH-DSA runs finish
/// on a loaded machine. The `_within` methods of [`CommandDeadline`] and
/// [`ChildDeadline`] take another.
pub const DEADLINE: Duration = Duration::from_secs(300);

/// How long the `cargo build` of the `oxi-ssl` binary a CLI test starts
/// may run: half an hour, for a cold release build on a loaded machine.
pub const BUILD_DEADLINE: Duration = Duration::from_secs(1800);

/// [`Command::output`] and [`Command::status`] with a deadline: a child
/// still running at it is killed, and the test fails, naming the program.
pub trait CommandDeadline {
    /// [`Command::output`] within [`DEADLINE`]: stdin closed, stdout and
    /// stderr read on threads of their own, so a full pipe holds nothing
    /// up.
    ///
    /// # Errors
    ///
    /// When the program does not start.
    ///
    /// # Panics
    ///
    /// When it runs past the deadline.
    fn output_in_time(&mut self) -> io::Result<Output> {
        self.output_within(DEADLINE)
    }

    /// [`CommandDeadline::output_in_time`] within `deadline`.
    ///
    /// # Errors
    ///
    /// When the program does not start.
    ///
    /// # Panics
    ///
    /// When it runs past `deadline`.
    fn output_within(&mut self, deadline: Duration) -> io::Result<Output>;

    /// [`Command::status`] within [`DEADLINE`]: the standard streams as
    /// set, else inherited.
    ///
    /// # Errors
    ///
    /// When the program does not start.
    ///
    /// # Panics
    ///
    /// When it runs past the deadline.
    fn status_in_time(&mut self) -> io::Result<ExitStatus> {
        self.status_within(DEADLINE)
    }

    /// [`CommandDeadline::status_in_time`] within `deadline`.
    ///
    /// # Errors
    ///
    /// When the program does not start.
    ///
    /// # Panics
    ///
    /// When it runs past `deadline`.
    fn status_within(&mut self, deadline: Duration) -> io::Result<ExitStatus>;
}

impl CommandDeadline for Command {
    fn output_within(&mut self, deadline: Duration) -> io::Result<Output> {
        let child = self
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        Ok(finish(
            child,
            deadline,
            &self.get_program().to_string_lossy(),
        ))
    }

    fn status_within(&mut self, deadline: Duration) -> io::Result<ExitStatus> {
        let mut child = self.spawn()?;
        Ok(wait(
            &mut child,
            deadline,
            &self.get_program().to_string_lossy(),
        ))
    }
}

/// [`Child::wait_with_output`] with a deadline: a child still running at
/// it is killed, and the test fails.
pub trait ChildDeadline {
    /// [`Child::wait_with_output`] within [`DEADLINE`]: stdin closed, as
    /// [`send_input`] leaves it, then stdout and stderr read on threads of
    /// their own while the child runs.
    ///
    /// # Errors
    ///
    /// None; the `Result` is [`Child::wait_with_output`]'s.
    ///
    /// # Panics
    ///
    /// When the child runs past the deadline.
    fn wait_with_output_in_time(self) -> io::Result<Output>;

    /// [`Child::wait`] within [`DEADLINE`], its streams left as they are.
    ///
    /// # Errors
    ///
    /// None; the `Result` is [`Child::wait`]'s.
    ///
    /// # Panics
    ///
    /// When the child runs past the deadline.
    fn wait_in_time(&mut self) -> io::Result<ExitStatus>;
}

impl ChildDeadline for Child {
    fn wait_with_output_in_time(self) -> io::Result<Output> {
        let label = format!("process {}", self.id());
        Ok(finish(self, DEADLINE, &label))
    }

    fn wait_in_time(&mut self) -> io::Result<ExitStatus> {
        let label = format!("process {}", self.id());
        Ok(wait(self, DEADLINE, &label))
    }
}

/// Closes `child`'s stdin, reads its stdout and stderr to their ends on
/// threads of their own, and waits for it within `deadline`.
fn finish(mut child: Child, deadline: Duration, label: &str) -> Output {
    drop(child.stdin.take());
    let drain = |stream: Option<Box<dyn Read + Send>>| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut stream) = stream {
                let _ = stream.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|stream| Box::new(stream) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|stream| Box::new(stream) as Box<dyn Read + Send>),
    );
    let status = wait(&mut child, deadline, label);
    Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    }
}

/// Waits for `child` within `deadline`, polling; one still running then
/// is killed and reaped, and the test fails.
fn wait(child: &mut Child, deadline: Duration, label: &str) -> ExitStatus {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status,
            Ok(None) if started.elapsed() < deadline => thread::sleep(POLL),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{label} ran past {deadline:?}");
            }
            Err(error) => panic!("{label}: waiting failed: {error}"),
        }
    }
}

/// How often [`wait`] looks at a child.
const POLL: Duration = Duration::from_millis(5);

fn probe(path: PathBuf) -> Option<Oracle> {
    let out = Command::new(&path).arg("version").output_in_time().ok()?;
    if !out.status.success() {
        return None;
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let release = parse_release(&version)?;
    Some(Oracle {
        path,
        version,
        release,
    })
}

fn parse_release(version: &str) -> Option<(u32, u32, u32)> {
    let number = version.split_whitespace().nth(1)?;
    let mut parts = number
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(str::parse::<u32>);
    let major = parts.next()?.ok()?;
    let minor = parts.next()?.ok()?;
    let patch = parts.next().and_then(Result::ok).unwrap_or(0);
    Some((major, minor, patch))
}

/// Decode a hex string. Returns `None` on an odd length or a non-hex digit.
pub fn hex(text: &str) -> Option<Vec<u8>> {
    let (pairs, odd) = text.as_bytes().as_chunks::<2>();
    if !odd.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some(nibble(high)? << 4 | nibble(low)?))
        .collect()
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Encode bytes as lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

pub mod residue;

/// Known-answer vectors in the `.kat` text format.
///
/// A `.kat` file is a list of records separated by blank lines. Each record
/// line is `key = value`. Lines starting with `#` are comments. Scripts in
/// `scripts/` convert each upstream vector set (ACVP JSON, CAVP `.rsp`,
/// Wycheproof JSON) into this format, repeating group parameters in every
/// record so each record stands alone.
pub mod kat {
    use std::path::{Path, PathBuf};

    /// One test case: its fields in file order.
    #[derive(Debug, Clone, Default)]
    pub struct Record {
        /// The 1-based line number where the record starts.
        pub line: usize,
        fields: Vec<(String, String)>,
    }

    impl Record {
        /// The value of `key`, if the record has it.
        pub fn get(&self, key: &str) -> Option<&str> {
            self.fields
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        }

        /// The value of `key` decoded from hex, if present and valid hex.
        pub fn bytes(&self, key: &str) -> Option<Vec<u8>> {
            super::hex(self.get(key)?)
        }

        /// The value of `key` parsed as an unsigned integer.
        pub fn number(&self, key: &str) -> Option<u64> {
            self.get(key)?.parse().ok()
        }

        /// Every field, in file order.
        pub fn fields(&self) -> &[(String, String)] {
            &self.fields
        }
    }

    /// An error reading a `.kat` file.
    #[derive(Debug)]
    pub enum Error {
        /// The file could not be read.
        Io(PathBuf, std::io::Error),
        /// A line is neither a comment, blank, nor `key = value`.
        Syntax(PathBuf, usize),
    }

    impl core::fmt::Display for Error {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Io(path, err) => write!(f, "{}: {err}", path.display()),
                Self::Syntax(path, line) => {
                    write!(f, "{}:{line}: expected `key = value`", path.display())
                }
            }
        }
    }

    impl std::error::Error for Error {}

    /// The `vectors/` folder of this crate.
    pub fn vectors_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors")
    }

    /// Read every record of the `.kat` file at `relative`, a path under
    /// [`vectors_dir`].
    pub fn load(relative: &str) -> Result<Vec<Record>, Error> {
        let path = vectors_dir().join(relative);
        let text = std::fs::read_to_string(&path).map_err(|err| Error::Io(path.clone(), err))?;
        parse(&text).map_err(|line| Error::Syntax(path, line))
    }

    /// Parse `.kat` text. On a malformed line, returns its 1-based number.
    pub fn parse(text: &str) -> Result<Vec<Record>, usize> {
        let mut records = Vec::new();
        let mut current = Record::default();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                if !current.fields.is_empty() {
                    records.push(core::mem::take(&mut current));
                }
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(index + 1)?;
            if current.fields.is_empty() {
                current.line = index + 1;
            }
            current
                .fields
                .push((key.trim().to_string(), value.trim().to_string()));
        }
        if !current.fields.is_empty() {
            records.push(current);
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::{PARITY_TARGET, hex, kat, parse_release, to_hex};

    /// The README and docs/PARITY.md declare the release line that
    /// `PARITY_TARGET` gives (ADR 0002), so a new target cannot land in
    /// the code without the documents, or the other way round.
    #[test]
    fn the_documents_declare_the_parity_target() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = manifest.ancestors().nth(2).expect("the workspace root");
        let declared = format!("**OpenSSL {PARITY_TARGET}**");
        for document in [root.join("README.md"), root.join("docs").join("PARITY.md")] {
            let text = std::fs::read_to_string(&document).expect("the document reads");
            assert!(
                text.contains(&declared),
                "{} does not declare {declared}",
                document.display()
            );
        }
    }

    /// A child still running at its deadline is killed and the test
    /// fails; one that ends in time gives its output.
    #[cfg(unix)]
    #[test]
    fn a_wait_ends_at_its_deadline() {
        use super::CommandDeadline;
        use std::process::Command;
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let late = std::panic::catch_unwind(|| {
            Command::new("sleep")
                .arg("30")
                .output_within(Duration::from_millis(300))
        });
        assert!(late.is_err(), "the wait did not end at its deadline");
        assert!(started.elapsed() < Duration::from_secs(20));
        let output = Command::new("sh")
            .args(["-c", "echo out; echo err >&2; exit 3"])
            .output_in_time()
            .expect("runs");
        assert_eq!(
            (output.status.code(), &output.stdout[..], &output.stderr[..]),
            (Some(3), &b"out\n"[..], &b"err\n"[..])
        );
    }

    #[test]
    fn parse_release_reads_three_part_version() {
        let version = "OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)";
        assert_eq!(parse_release(version), Some((4, 1, 1)));
    }

    #[test]
    fn parse_release_reads_letter_suffixed_version() {
        assert_eq!(
            parse_release("OpenSSL 1.1.1w  11 Sep 2023"),
            Some((1, 1, 1))
        );
    }

    #[test]
    fn hex_round_trips() {
        let bytes = [0x00, 0x7f, 0x80, 0xff];
        assert_eq!(hex(&to_hex(&bytes)), Some(bytes.to_vec()));
    }

    #[test]
    fn hex_rejects_odd_length() {
        assert_eq!(hex("abc"), None);
    }

    #[test]
    fn kat_parse_splits_records_on_blank_lines() {
        let text = "# comment\na = 01\nb = x y\n\n\nc = 02\n";
        let records = kat::parse(text).unwrap_or_default();
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn kat_parse_keeps_values_with_equals_signs() {
        let records = kat::parse("msg = a=b\n").unwrap_or_default();
        assert_eq!(records.first().and_then(|r| r.get("msg")), Some("a=b"));
    }

    #[test]
    fn kat_parse_reports_line_of_malformed_entry() {
        assert_eq!(kat::parse("a = 1\nnot a field\n").err(), Some(2));
    }
}
