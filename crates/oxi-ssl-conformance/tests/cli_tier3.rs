//! Differential tests of the tier 3 commands `mac`, `kdf`, `ciphers`,
//! `crl` and `dhparam` against the `openssl` oracles.
//!
//! - Every case of the recorded corpus for the five commands, and their
//!   pending lines, run through `oxi-ssl` and each oracle live.
//! - `mac` and `kdf` over random keys, messages and parameters of every
//!   MAC and KDF, against each oracle.
//! - `ciphers`: the cipher strings scripts use, under every `-s` and
//!   protocol setting, against the oracle given the same string under
//!   oxi-ssl's base order (ChaCha20-Poly1305 first), without the suites
//!   oxi-ssl does not run.
//! - `crl`: `-text` and the printing options over every CRL fixture of
//!   `x509-crl/` from both oracles; round trips of PEM and DER and delta
//!   CRLs, each side reading and verifying the other's.
//! - `dhparam`: every parameter form each side writes, read and checked by
//!   the other; safe primes each side generates, of each generator,
//!   checked by both and printed alike but for `p`.
//!
//! A run compares the exit status, stdout, stderr without the oracle's
//! error-stack lines, and every file the run wrote. Against a 4.1 oracle,
//! the parity target, every run must agree but those [`DIFFERENCES`]
//! lists with the rule behind oxi-ssl's answer; against any other the
//! agreement is counted and printed under `--nocapture`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{BUILD_DEADLINE, CommandDeadline, Oracle, oracles};

const THREADS: usize = 4;

/// Runs that differ from 4.1.1 by design, by label (a trailing `*`
/// matches a prefix), with the rule behind oxi-ssl's answer.
const DIFFERENCES: &[(&str, &str)] = &[
    ("pending-mac-hmac-sm3", SM3),
    ("pending-kdf-hkdf-sm3", SM3),
    ("pending-mac-hmac-digest-twice", DOUBLE_FREE),
    ("pending-mac-provider-legacy", PROVIDERS),
    ("pending-kdf-kbkdf-r-8-long", KBKDF_BLOCKS),
    ("pending-kdf-kbkdf-cmac-r-8-long", KBKDF_BLOCKS),
    ("pending-kdf-krb5kdf-*", KRB5_MODES),
    ("pending-kdf-propquery", PROPERTIES),
    ("pending-dhparam-bad-*", DH_LOAD),
    ("pending-dhparam-dsaparam-generate", DSA),
    ("pending-ciphers-list-*", SUITES),
    ("pending-ciphers-V*", SUITES),
    ("pending-ciphers-error-*", SUITES),
    ("pending-ciphers-default*", CHACHA_FIRST),
    ("pending-ciphers-s-all", SECURITY_LEVELS),
    ("pending-ciphers-suiteb128", SUITE_B),
];

/// The CRL fixtures whose extension values are BER, with the printing run
/// (`crl-text` or `crl-prints`) that prints them otherwise than 4.1.1, in
/// both oracles' fixture folders: each differs by [`BER`].
const BER_FIXTURES: &[(&str, &str)] = &[
    ("text", "revocation/delta/freshest-ber/a.crl.pem"),
    ("text", "revocation/indirect/newer-ci-longlen/b.crl.pem"),
    ("text", "revocation/sources/akid-indefinite/a.crl.pem"),
    ("text", "revocation/sources/akid-longlen/a.crl.pem"),
    ("text", "revocation/sources/akid-segmented-key-id/a.crl.pem"),
    (
        "text",
        "revocation/delta/indicator-long-form-releases/b.crl.pem",
    ),
    (
        "text",
        "revocation/delta/indicator-long-form-revokes/b.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-ca-long-form-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-ca-long-form-revoking/a.crl.pem",
    ),
    ("text", "revocation/sources/idp-indefinite-clean/a.crl.pem"),
    (
        "text",
        "revocation/sources/idp-indefinite-revoking/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-length-zeros-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-length-zeros-revoking/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-nine-length-octets-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-nine-length-octets-revoking/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-reasons-constructed-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-reasons-constructed-revoking/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-reasons-long-form-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-reasons-long-form-revoking/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-sequence-long-form-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/idp-sequence-long-form-revoking/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/number-length-zeros-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/number-length-zeros-revoking/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/number-long-form-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/number-long-form-revoking/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/number-nine-length-octets-clean/a.crl.pem",
    ),
    (
        "text",
        "revocation/sources/number-nine-length-octets-revoking/a.crl.pem",
    ),
    (
        "prints",
        "revocation/sources/number-length-zeros-clean/a.crl.pem",
    ),
    (
        "prints",
        "revocation/sources/number-length-zeros-revoking/a.crl.pem",
    ),
    (
        "prints",
        "revocation/sources/number-long-form-clean/a.crl.pem",
    ),
    (
        "prints",
        "revocation/sources/number-long-form-revoking/a.crl.pem",
    ),
    (
        "prints",
        "revocation/sources/number-nine-length-octets-clean/a.crl.pem",
    ),
    (
        "prints",
        "revocation/sources/number-nine-length-octets-revoking/a.crl.pem",
    ),
];

const SM3: &str = "oxi-ssl has no SM3";
const DOUBLE_FREE: &str = "the oracle aborts on a repeated -digest (free(): double free detected); oxi-ssl takes the last";
const PROVIDERS: &str = "provider options other than default and base are not implemented";
const KBKDF_BLOCKS: &str =
    "NIST SP 800-108 Rev. 1 section 4 allows at most 2^r - 1 blocks; the oracle derives more";
const KRB5_MODES: &str = "oxi-ssl's KRB5KDF runs over CBC and ECB, as RFC 3961 defines it; the oracle also runs other modes and ChaCha20";
const PROPERTIES: &str = "the properties parameter is not matched against providers";
const DH_LOAD: &str = "the DH library refuses at load parameters the oracle loads and only -check calls invalid (docs/research/dh-oracle.md)";
const DSA: &str = "oxi-ssl has no DSA";
const SUITES: &str = "oxi-ssl lists only the suites its TLS library runs: no ARIA, Camellia, DSS, anonymous, SRP or NULL suites";
const CHACHA_FIRST: &str = "ChaCha20-Poly1305 comes first of the default TLS 1.3 suites, as the TLS library prefers it (ADR 0011)";
const SECURITY_LEVELS: &str = "oxi-ssl has no security levels: -s keeps the CCM suites with an 8-byte tag that the oracle's level 2 drops";
const SUITE_B: &str = "oxi-ssl has no Suite B mode, so the SUITEB aliases name nothing";
const BER: &str = "X.690 and RFC 5280 make extension values DER: the CRL printer reads them as DER and prints a BER value as octets, where the oracle reads BER";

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

/// What one run printed and wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Printed {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    files: BTreeMap<String, Vec<u8>>,
}

impl Printed {
    fn show(&self) -> String {
        format!(
            "exit {:?} | out: {} | err: {} | files: {:?}",
            self.status,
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

/// One command line, its files and its stdin.
#[derive(Clone)]
struct Run {
    label: String,
    args: Vec<String>,
    stdin: Vec<u8>,
    files: Vec<(String, Vec<u8>)>,
    /// Variables the case sets, as the corpus's `env.add.NAME`.
    env: Vec<(String, String)>,
}

static SERIAL_DIR: AtomicUsize = AtomicUsize::new(0);

/// The empty configuration file every run reads unless its case names
/// another, as the corpus is recorded with no configuration: a name in the
/// run's folder, which every platform opens.
const NO_CONFIG: &str = ".empty.cnf";

/// A fresh folder holding the corpus fixtures `keys/`, `x509/` and
/// `verify/`, the empty configuration file, and `files`.
fn folder(files: &[(String, Vec<u8>)]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_tier3")
        .join(SERIAL_DIR.fetch_add(1, Ordering::Relaxed).to_string());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    fs::write(dir.join(NO_CONFIG), b"").unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    for fixture in ["keys", "x509", "verify"] {
        copy_tree(&corpus().join("files").join(fixture), &dir.join(fixture));
    }
    for (name, contents) in files {
        let path = dir.join(name);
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

/// Runs `binary ARGS` in `dir` with `stdin`, returning what it printed and
/// the files it made there.
fn run_in(
    binary: &Path,
    dir: &Path,
    args: &[String],
    stdin: &[u8],
    env: &[(String, String)],
) -> Printed {
    let before: Vec<_> = fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
        .unwrap_or_default();
    let child = Command::new(binary)
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", NO_CONFIG)
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    let output = finish(child, stdin, binary, args);
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if !before.contains(&entry.file_name()) && entry.path().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            files.insert(name, fs::read(entry.path()).unwrap_or_default());
        }
    }
    Printed {
        status: output.status.code(),
        stdout: without_stack(&output.stdout),
        stderr: without_stack(&output.stderr),
        files,
    }
}

/// How long one run may take: SLH-DSA's slowest sets sign in seconds, and
/// the oracle's search for a 2048-bit safe prime has no fixed bound, so it
/// can pass two minutes on a loaded machine.
const DEADLINE: Duration = Duration::from_secs(600);

/// What the child printed, with `stdin` written to it and its output read
/// on threads of their own, so that a full pipe holds nothing up; a child
/// still running at the deadline is killed and the test fails.
fn finish(mut child: Child, stdin: &[u8], binary: &Path, args: &[String]) -> Output {
    let input = child.stdin.take();
    let stdin = stdin.to_vec();
    let writer = thread::spawn(move || {
        if let Some(mut input) = input {
            let _ = input.write_all(&stdin);
        }
    });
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
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < DEADLINE => thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "{} {} ran past {DEADLINE:?}",
                    binary.display(),
                    args.join(" ")
                );
            }
        }
    };
    let _ = writer.join();
    Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    }
}

fn run(binary: &Path, run: &Run) -> Printed {
    let dir = folder(&run.files);
    let printed = run_in(binary, &dir, &run.args, &run.stdin, &run.env);
    let _ = fs::remove_dir_all(&dir);
    printed
}

/// Runs `jobs` on [`THREADS`] threads and gives their results in order.
fn parallel<T: Send>(jobs: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(jobs));
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                loop {
                    let job = next.fetch_add(1, Ordering::Relaxed);
                    if job >= jobs {
                        break;
                    }
                    let result = work(job);
                    results.lock().expect("lock").push((job, result));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("lock");
    results.sort_by_key(|(job, _)| *job);
    results.into_iter().map(|(_, result)| result).collect()
}

fn release(oracle: &Oracle) -> String {
    let (major, minor, patch) = oracle.release;
    format!("{major}.{minor}.{patch}")
}

fn explained(label: &str) -> Option<&'static str> {
    let ber = label
        .strip_prefix("crl-")
        .and_then(|rest| rest.split_once('-'))
        .and_then(|(kind, rest)| Some((kind, rest.split_once("/x509-crl/")?.1)))
        .is_some_and(|fixture| BER_FIXTURES.contains(&fixture));
    if ber {
        return Some(BER);
    }
    DIFFERENCES
        .iter()
        .find(|(pattern, _)| match pattern.strip_suffix('*') {
            Some(prefix) => label.starts_with(prefix),
            None => label == *pattern,
        })
        .map(|(_, rule)| *rule)
}

/// Runs every run through oxi-ssl and each oracle, prints the agreement
/// per oracle, and fails on a 4.1 disagreement no difference explains or
/// a difference that no longer differs.
fn compare(what: &str, runs: &[Run]) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP {what}: no oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let ours = parallel(runs.len(), |job| run(oxi_ssl(), &runs[job]));
    let mut failures = Vec::new();
    for oracle in &oracles {
        let theirs = parallel(runs.len(), |job| run(&oracle.path, &runs[job]));
        let target = oracle.at_least(4, 1);
        let (mut agree, mut listed) = (0, 0);
        for ((run, ours), theirs) in runs.iter().zip(&ours).zip(&theirs) {
            let rule = explained(&run.label);
            if ours == theirs {
                agree += 1;
                if target && rule.is_some() {
                    failures.push(format!("{}: listed as a difference but agrees", run.label));
                }
                continue;
            }
            if !target {
                continue;
            }
            match rule {
                Some(rule) => {
                    listed += 1;
                    println!("difference {}: {rule}", run.label);
                }
                None => failures.push(format!(
                    "{} ({}):\n  oxi-ssl {}\n  {} {}",
                    run.label,
                    run.args.join(" "),
                    ours.show(),
                    release(oracle),
                    theirs.show()
                )),
            }
        }
        println!(
            "{what}: {agree} of {} agree with {}{}",
            runs.len(),
            release(oracle),
            if target {
                format!(", {listed} listed differences")
            } else {
                String::new()
            }
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The strings of a TOML array of basic strings, as the corpus writes
/// `args = [...]`.
fn toml_strings(text: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut value = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => value.push('\n'),
                    Some('t') => value.push('\t'),
                    Some('r') => value.push('\r'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        let code = u32::from_str_radix(&hex, 16).unwrap_or(0xfffd);
                        value.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    Some('U') => {
                        let hex: String = chars.by_ref().take(8).collect();
                        let code = u32::from_str_radix(&hex, 16).unwrap_or(0xfffd);
                        value.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    Some(other) => value.push(other),
                    None => break,
                },
                _ => value.push(c),
            }
        }
        strings.push(value);
    }
    strings
}

/// The files of a case's `.in` folder, by their path under it.
fn case_files(dir: &Path, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
        if entry.path().is_dir() {
            case_files(&entry.path(), &format!("{name}/"), out);
        } else {
            out.push((name, fs::read(entry.path()).unwrap_or_default()));
        }
    }
}

/// Every case of the corpus for the five commands that runs on this
/// platform.
fn corpus_runs() -> Vec<Run> {
    let platforms = fs::read_to_string(corpus().join("platforms.jsonl")).unwrap_or_default();
    let mut names: Vec<PathBuf> = fs::read_dir(corpus())
        .unwrap_or_else(|err| panic!("{}: {err}", corpus().display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension() == Some(OsStr::new("toml"))
                && path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|name| PREFIXES.iter().any(|prefix| name.starts_with(prefix)))
        })
        .collect();
    names.sort();
    let mut runs = Vec::new();
    for toml in names {
        let stem = toml.with_extension("");
        let label = stem
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !cfg!(unix) && platforms.contains(&format!("\"name\": \"{label}\"")) {
            continue;
        }
        let text =
            fs::read_to_string(&toml).unwrap_or_else(|err| panic!("{}: {err}", toml.display()));
        let args_line = text
            .lines()
            .find(|line| line.starts_with("args = "))
            .unwrap_or_else(|| panic!("{}: no args", toml.display()));
        let args = toml_strings(args_line);
        let stdin = fs::read(stem.with_extension("stdin")).unwrap_or_default();
        let mut files = Vec::new();
        case_files(&stem.with_extension("in"), "", &mut files);
        let env = text
            .lines()
            .filter_map(|line| line.strip_prefix("env.add."))
            .filter_map(|line| {
                let (name, value) = line.split_once(" = ")?;
                Some((name.to_string(), toml_strings(value).pop()?))
            })
            .collect();
        runs.push(Run {
            label,
            args,
            stdin,
            files,
            env,
        });
    }
    runs
}

/// The value of `"key": "..."` in one JSON line of the corpus, unescaped.
fn json_string(line: &str, key: &str) -> Option<String> {
    let start = line.find(&format!("\"{key}\": \""))? + key.len() + 5;
    let mut value = String::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(value),
            '\\' => match chars.next()? {
                'n' => value.push('\n'),
                't' => value.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    value.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                other => value.push(other),
            },
            _ => value.push(c),
        }
    }
    None
}

/// The strings of `"key": [...]` in one JSON line, unescaped.
fn json_strings(line: &str, key: &str) -> Vec<String> {
    let Some(start) = line.find(&format!("\"{key}\": [")) else {
        return Vec::new();
    };
    let rest = &line[start + key.len() + 4..];
    let end = rest.find(']').unwrap_or(rest.len());
    toml_strings(&rest[..end])
}

/// The lines of `pending.jsonl` for the five commands, which the corpus
/// does not hold since they differ by a rule the differences list. Their
/// `files` are plain text with no `"` inside.
fn pending_runs() -> Vec<Run> {
    let text = fs::read_to_string(corpus().join("pending.jsonl")).unwrap_or_default();
    let mut runs = Vec::new();
    for line in text.lines() {
        let Some(name) = json_string(line, "name") else {
            continue;
        };
        if !PREFIXES.iter().any(|prefix| name.starts_with(prefix)) {
            continue;
        }
        let mut files = Vec::new();
        if let Some(start) = line.find("\"files\": {") {
            let body = &line[start + 10..];
            let body = &body[..body.find('}').unwrap_or(body.len())];
            let strings = toml_strings(body);
            for pair in strings.chunks(2) {
                if let [name, contents] = pair {
                    files.push((name.clone(), contents.clone().into_bytes()));
                }
            }
        }
        runs.push(Run {
            label: format!("pending-{name}"),
            args: json_strings(line, "args"),
            stdin: json_string(line, "stdin").unwrap_or_default().into_bytes(),
            files,
            env: Vec::new(),
        });
    }
    runs
}

/// The corpus and pending names of the five commands.
const PREFIXES: [&str; 5] = ["mac-", "kdf-", "ciphers-", "crl-", "dhparam-"];

#[test]
fn every_tier3_corpus_case_matches_the_oracles() {
    compare("tier 3 corpus", &corpus_runs());
}

#[test]
fn pending_tier3_lines_differ_only_as_listed() {
    compare("tier 3 pending", &pending_runs());
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

/// A run of `args` with `stdin` and no files.
fn plain(label: String, args: Vec<String>, stdin: Vec<u8>) -> Run {
    Run {
        label,
        args,
        stdin,
        files: Vec::new(),
        env: Vec::new(),
    }
}

/// splitmix64 over `seed`: `len` bytes of test input.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        out.extend((z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A KDF, its fixed `-kdfopt`s, and the octet parameters drawn at random
/// with their lengths.
type KdfRun = (
    &'static str,
    &'static [&'static str],
    &'static [(&'static str, usize)],
);

/// `mac` over random keys and messages for every MAC and its parameters,
/// and `kdf` over random secrets and parameters for every KDF.
#[test]
fn macs_and_kdfs_match_on_random_inputs() {
    let mut runs = Vec::new();
    let mut seed = 1u64;
    let mut next = |len: usize| {
        seed += 1;
        bytes(seed, len)
    };
    let macs: &[(&[&str], usize)] = &[
        (&["-digest", "SHA256", "HMAC"], 37),
        (&["-digest", "SHA1", "HMAC"], 64),
        (&["-digest", "SHA3-512", "HMAC"], 200),
        (&["-digest", "SHA512-256", "HMAC"], 0),
        (&["-digest", "BLAKE2S256", "HMAC"], 9),
        (&["-cipher", "AES-256-CBC", "CMAC"], 32),
        (&["-cipher", "ARIA-192-CBC", "CMAC"], 24),
        (&["-cipher", "CAMELLIA-128-CBC", "CMAC"], 16),
        (&["-cipher", "DES-EDE3-CBC", "CMAC"], 24),
        (&["-cipher", "DES-EDE-CBC", "CMAC"], 16),
        (&["-macopt", "size:48", "KMAC128"], 40),
        (&["-macopt", "xof:1", "-macopt", "size:100", "KMAC256"], 4),
        (
            &["-macopt", "size:8", "-macopt", "c-rounds:3", "SIPHASH"],
            16,
        ),
        (&["POLY1305"], 32),
        (&["-macopt", "size:20", "BLAKE2BMAC"], 64),
        (&["-macopt", "size:7", "BLAKE2SMAC"], 1),
    ];
    for (index, (args, key_len)) in macs.iter().enumerate() {
        for message_len in [0, 1, 63, 64, 65, 1000, 70_000] {
            let mut argv = strings(&["mac"]);
            argv.extend(strings(&args[..args.len() - 1]));
            argv.extend(strings(&[
                "-macopt",
                &format!("hexkey:{}", hex(&next(*key_len))),
            ]));
            argv.push(args[args.len() - 1].to_string());
            runs.push(plain(
                format!("random-mac-{index}-{message_len}"),
                argv,
                next(message_len),
            ));
        }
    }
    for (index, message_len) in [0usize, 5, 16, 31, 100].into_iter().enumerate() {
        let iv = next(message_len % 13 + 1);
        let argv = strings(&[
            "mac",
            "-cipher",
            "AES-128-GCM",
            "-macopt",
            &format!("hexkey:{}", hex(&next(16))),
            "-macopt",
            &format!("hexiv:{}", hex(&iv)),
            "GMAC",
        ]);
        runs.push(plain(
            format!("random-gmac-{index}"),
            argv,
            next(message_len),
        ));
    }
    let kdfs: &[KdfRun] = &[
        (
            "HKDF",
            &["digest:SHA384"],
            &[("key", 33), ("salt", 9), ("info", 70)],
        ),
        (
            "HKDF",
            &["digest:SHA256", "mode:EXPAND_ONLY"],
            &[("key", 32), ("info", 3)],
        ),
        (
            "TLS1-PRF",
            &["digest:SHA512"],
            &[("secret", 48), ("seed", 77)],
        ),
        (
            "TLS1-PRF",
            &["digest:MD5-SHA1"],
            &[("secret", 47), ("seed", 64)],
        ),
        (
            "PBKDF2",
            &["digest:SHA3-256", "iter:7"],
            &[("pass", 12), ("salt", 16)],
        ),
        (
            "SCRYPT",
            &["n:64", "r:2", "p:3"],
            &[("pass", 8), ("salt", 8)],
        ),
        ("SSKDF", &["digest:SHA224"], &[("key", 21), ("info", 11)]),
        (
            "SSKDF",
            &["mac:HMAC", "digest:SHA512"],
            &[("key", 21), ("info", 11), ("salt", 30)],
        ),
        (
            "SSKDF",
            &["mac:KMAC256", "maclen:40"],
            &[("key", 21), ("info", 11), ("salt", 30)],
        ),
        ("X963KDF", &["digest:SHA384"], &[("key", 66), ("info", 20)]),
        (
            "X942KDF-ASN1",
            &["digest:SHA256", "cekalg:AES-256-WRAP"],
            &[("key", 32), ("partyu-info", 9), ("supp-privinfo", 4)],
        ),
        (
            "KBKDF",
            &["mac:HMAC", "digest:SHA384", "mode:FEEDBACK"],
            &[("key", 32), ("salt", 5), ("info", 6), ("seed", 48)],
        ),
        (
            "KBKDF",
            &["mac:KMAC128"],
            &[("key", 16), ("salt", 5), ("info", 6)],
        ),
        (
            "SSHKDF",
            &["digest:SHA1", "type:E"],
            &[("key", 40), ("xcghash", 20), ("session_id", 20)],
        ),
        (
            "ARGON2ID",
            &["iter:2", "memcost:64", "lanes:2"],
            &[("pass", 10), ("salt", 16), ("secret", 8), ("ad", 5)],
        ),
        ("ARGON2D", &["version:16"], &[("pass", 10), ("salt", 8)]),
        (
            "TLS13-KDF",
            &["digest:SHA256", "mode:EXPAND_ONLY", "prefix:tls13 "],
            &[("key", 32), ("label", 9), ("data", 32)],
        ),
        (
            "PKCS12KDF",
            &["digest:SHA256", "iter:3", "id:2"],
            &[("pass", 10), ("salt", 8)],
        ),
        (
            "IKEV2KDF",
            &["digest:SHA384", "mode:1"],
            &[("key", 48), ("secret", 100), ("ni", 16), ("nr", 32)],
        ),
        (
            "IKEV2KDF",
            &["digest:SHA256", "mode:1"],
            &[("seed", 32), ("ni", 8), ("nr", 8), ("spii", 8), ("spir", 8)],
        ),
        (
            "HMAC-DRBG-KDF",
            &["digest:SHA512"],
            &[("entropy", 32), ("nonce", 16)],
        ),
        (
            "KBKDF",
            &["mac:CMAC", "cipher:AES-128-CBC", "mode:FEEDBACK"],
            &[("key", 16), ("salt", 5), ("info", 6), ("seed", 16)],
        ),
        (
            "KBKDF",
            &["mac:CMAC", "cipher:DES-EDE3-CBC", "r:16"],
            &[("key", 24), ("salt", 3), ("info", 4)],
        ),
    ];
    // KDFs whose output has one length, or a few.
    let exact: &[(KdfRun, &[usize])] = &[
        (
            (
                "TLS13-KDF",
                &[
                    "digest:SHA384",
                    "mode:EXTRACT_ONLY",
                    "prefix:tls13 ",
                    "label:derived",
                ],
                &[("key", 48), ("salt", 48)],
            ),
            &[48, 32],
        ),
        (
            (
                "IKEV2KDF",
                &["digest:SHA256"],
                &[("secret", 60), ("ni", 8), ("nr", 12)],
            ),
            &[32, 31],
        ),
        (
            (
                "IKEV2KDF",
                &["digest:SHA1", "mode:2"],
                &[("key", 20), ("secret", 100), ("ni", 9), ("nr", 9)],
            ),
            &[20],
        ),
        (
            ("SNMPKDF", &["digest:SHA256"], &[("pass", 12), ("eid", 9)]),
            &[32, 20],
        ),
        (
            (
                "KRB5KDF",
                &["cipher:AES-256-CBC"],
                &[("key", 32), ("constant", 5)],
            ),
            &[32, 16],
        ),
        (
            (
                "KRB5KDF",
                &["cipher:DES-EDE3-CBC"],
                &[("key", 24), ("constant", 5)],
            ),
            &[24, 21, 16],
        ),
        (
            (
                "KRB5KDF",
                &["cipher:CAMELLIA-128-ECB"],
                &[("key", 16), ("constant", 16)],
            ),
            &[16],
        ),
        // SRTP keys the length their label names, and one byte short. A
        // longer output's tail is the oracle's buffer as it found it.
        (
            (
                "SRTPKDF",
                &["cipher:AES-192-CTR", "label:1", "kdr:65536"],
                &[("key", 24), ("salt", 14), ("index", 6)],
            ),
            &[20, 19],
        ),
        (
            (
                "SRTPKDF",
                &["cipher:AES-128-CTR", "label:5", "kdr:2"],
                &[("key", 16), ("salt", 16), ("index", 4)],
            ),
            &[14, 13],
        ),
        // N r p just past 2^24 blocks of work, within the default memory.
        (
            (
                "SCRYPT",
                &["n:16384", "r:1", "p:1025"],
                &[("pass", 8), ("salt", 8)],
            ),
            &[16],
        ),
    ];
    let kdfs: Vec<(KdfRun, &[usize])> = kdfs
        .iter()
        .map(|&run| (run, &[1usize, 16, 33, 64, 257][..]))
        .chain(exact.iter().copied())
        .collect();
    for (index, ((name, fixed, random), keylens)) in kdfs.iter().enumerate() {
        for &keylen in keylens.iter() {
            let mut argv = strings(&["kdf", "-keylen", &keylen.to_string()]);
            for option in fixed.iter() {
                argv.extend(strings(&["-kdfopt", option]));
            }
            for (param, len) in random.iter() {
                argv.extend(strings(&[
                    "-kdfopt",
                    &format!("hex{param}:{}", hex(&next(*len))),
                ]));
            }
            argv.push((*name).to_string());
            runs.push(plain(
                format!("random-kdf-{index}-{keylen}"),
                argv,
                Vec::new(),
            ));
        }
    }
    compare("random mac and kdf", &runs);
}

/// The cipher strings `ciphers` is checked with: those scripts use most,
/// and one of each alias and operator.
const CIPHER_STRINGS: &[&str] = &[
    "DEFAULT",
    "ALL",
    "HIGH",
    "MEDIUM",
    "HIGH:!aNULL:!MD5",
    "HIGH:!aNULL:!MD5:!RC4",
    "ALL:!aNULL:!eNULL",
    "ECDHE:!aNULL",
    "ECDHE+AESGCM",
    "EECDH+AESGCM:EDH+AESGCM",
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384",
    "AESGCM",
    "AES256",
    "AES128",
    "AES",
    "CHACHA20",
    "kRSA",
    "RSA",
    "aRSA",
    "aECDSA",
    "ECDSA",
    "PSK",
    "aPSK",
    "kPSK",
    "kECDHEPSK",
    "kDHEPSK",
    "kRSAPSK",
    "SHA256",
    "SHA384",
    "SHA1",
    "SHA",
    "CBC",
    "TLSv1.2",
    "TLSv1.0",
    "TLSv1",
    "AESCCM",
    "AESCCM8",
    "COMPLEMENTOFDEFAULT",
    "DEFAULT:@SECLEVEL=0",
    "DEFAULT:@SECLEVEL=2",
    "HIGH:@STRENGTH",
    "ALL:@STRENGTH",
    "DEFAULT:!kRSA",
    "DEFAULT:!PSK",
    "ALL:!PSK:!SRP",
    "DEFAULT:-ECDHE:ECDHE",
    "ALL:+kRSA",
    "ALL:+SHA1:+SHA256",
    "DH",
    "DHE",
    "EDH",
    "ECDH",
    "EECDH",
    "kDHE",
    "kECDHE",
    "high",
    "DEFAULT+AES",
    "ALL:-AES256:AES256",
    "kRSA:@STRENGTH:+AES256",
    "!aNULL:HIGH",
    "HIGH:MEDIUM:!aNULL",
    "ECDSA+AESGCM:ECDSA+CHACHA20:RSA+AESGCM",
    "AES128-SHA:kRSA",
    "TLS_RSA_WITH_AES_128_CBC_SHA:kRSA",
    "BOGUS:kRSA",
    "kRSA+BOGUS:aRSA",
    "!ALL",
    "SSLv3",
];

/// `ciphers` under every `-s` and protocol setting, each oracle given the
/// same string under oxi-ssl's base order: `CHACHA20:-CHACHA20:` first
/// adds the ChaCha20-Poly1305 suites and takes them out again, which moves
/// them to the front of the oracle's list, as oxi-ssl's base order has
/// them. The oracle's list then loses the suites oxi-ssl does not run and,
/// under `-s`, oxi-ssl's loses the CCM suites with an 8-byte tag, which the
/// oracle's security level 2 drops and oxi-ssl, with no security levels,
/// keeps, and under `-s -tls1` and `-tls1_1` oxi-ssl, which has no TLS
/// 1.0 or 1.1, lists nothing where the oracle at security level 0 lists
/// the suites those protocols run. The TLS 1.3 suites the oracle lists by
/// default are compared with ChaCha20-Poly1305 first, as oxi-ssl lists
/// them.
#[test]
fn cipher_lists_agree_under_the_rules() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP ciphers: no oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let runs: Vec<(Vec<&str>, &str)> = [
        &[][..],
        &["-s"],
        &["-s", "-psk"],
        &["-s", "-tls1_2"],
        &["-s", "-tls1_3"],
        &["-s", "-tls1"],
        &["-s", "-tls1_1"],
    ]
    .iter()
    .flat_map(|flags| CIPHER_STRINGS.iter().map(|text| (flags.to_vec(), *text)))
    .collect();
    let list = |output: &Printed| -> Vec<String> {
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .split(':')
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect()
    };
    let ours = parallel(runs.len(), |job| {
        let (flags, text) = &runs[job];
        let mut args = strings(&["ciphers"]);
        args.extend(strings(flags));
        args.push((*text).to_string());
        run(oxi_ssl(), &plain(String::new(), args, Vec::new()))
    });
    let known: Vec<String> = {
        let all = run(
            oxi_ssl(),
            &plain(
                String::new(),
                strings(&[
                    "ciphers",
                    "-ciphersuites",
                    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256",
                    "ALL",
                ]),
                Vec::new(),
            ),
        );
        list(&all)
    };
    let mut failures = Vec::new();
    for oracle in &oracles {
        let theirs = parallel(runs.len(), |job| {
            let (flags, text) = &runs[job];
            let text = match text.get(..7) {
                Some(head) if head.eq_ignore_ascii_case("DEFAULT") => {
                    format!("ALL:!COMPLEMENTOFDEFAULT:!eNULL{}", &text[7..])
                }
                _ => (*text).to_string(),
            };
            let mut args = strings(&["ciphers"]);
            args.extend(strings(flags));
            args.push(format!("CHACHA20:-CHACHA20:{text}"));
            run(&oracle.path, &plain(String::new(), args, Vec::new()))
        });
        let mut agree = 0;
        for (((flags, text), ours), theirs) in runs.iter().zip(&ours).zip(&theirs) {
            // oxi-ssl has no TLS 1.0 or 1.1, which the oracle allows at
            // security level 0.
            let old_protocol = flags.contains(&"-tls1") || flags.contains(&"-tls1_1");
            let mut expected: Vec<String> = list(theirs)
                .into_iter()
                .filter(|name| known.contains(name) && !old_protocol)
                .collect();
            let tls13 = expected
                .iter()
                .filter(|name| name.starts_with("TLS_"))
                .count();
            expected[..tls13].sort_by_key(|name| !name.contains("CHACHA"));
            let got: Vec<String> = list(ours)
                .into_iter()
                .filter(|name| !(flags.contains(&"-s") && name.contains("CCM8")))
                .collect();
            if ours.status == theirs.status && got == expected {
                agree += 1;
            } else if oracle.at_least(4, 1) {
                failures.push(format!(
                    "ciphers {} {text}:\n  oxi-ssl {:?} {got:?}\n  {} {:?} {expected:?}",
                    flags.join(" "),
                    ours.status,
                    release(oracle),
                    theirs.status
                ));
            }
        }
        println!(
            "ciphers lists: {agree} of {} agree with {} under the rules",
            runs.len(),
            release(oracle)
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Every file under `dir` whose name ends in `suffix`, sorted.
fn files_under(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.to_string_lossy().ends_with(suffix) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Every CRL fixture of `x509-crl/`, from both oracles, as (label, path).
fn crl_files() -> Vec<(String, PathBuf)> {
    let root = vectors_dir().join("oracle");
    let mut found = Vec::new();
    for release in ["4.1.1", "3.5.10"] {
        let dir = root.join(release).join("x509-crl");
        for path in files_under(&dir, ".crl.pem")
            .into_iter()
            .chain(files_under(&dir, ".crl.der"))
        {
            let relative = path.strip_prefix(&root).unwrap_or(&path);
            let label: Vec<String> = relative
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            found.push((label.join("/"), path));
        }
    }
    found
}

/// `-text` and every printing option over every CRL fixture.
#[test]
fn every_crl_fixture_prints_alike() {
    let mut runs = Vec::new();
    for (label, path) in crl_files() {
        let contents = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let der = label.ends_with(".der");
        let name = if der { "c.der" } else { "c.pem" };
        let inform: &[&str] = if der { &["-inform", "DER"] } else { &[] };
        for (kind, options) in [
            ("text", &["-text", "-noout"][..]),
            (
                "prints",
                &[
                    "-noout",
                    "-issuer",
                    "-hash",
                    "-hash_old",
                    "-lastupdate",
                    "-nextupdate",
                    "-crlnumber",
                    "-fingerprint",
                ],
            ),
            (
                "pem",
                &["-nameopt", "RFC2253", "-issuer", "-sha256", "-fingerprint"],
            ),
        ] {
            let mut args = strings(&["crl", "-in", name]);
            args.extend(strings(inform));
            args.extend(strings(options));
            runs.push(Run {
                label: format!("crl-{kind}-{label}"),
                args,
                stdin: Vec::new(),
                files: vec![(name.to_string(), contents.clone())],
                env: Vec::new(),
            });
        }
    }
    compare("crl fixtures", &runs);
}

/// What `binary ARGS` prints in a folder holding `files`.
fn output_of(binary: &Path, args: &[&str], files: &[(String, Vec<u8>)]) -> Printed {
    run(
        binary,
        &Run {
            label: String::new(),
            args: strings(args),
            stdin: Vec::new(),
            files: files.to_vec(),
            env: Vec::new(),
        },
    )
}

/// Each side writes every CRL fixture again in PEM and DER, and the other
/// reads what it wrote to the same text; `-gendelta` makes the same delta
/// CRL on both sides, which each verifies against the CA.
#[test]
fn crls_round_trip() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP crl round trips: no oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let pems: Vec<(String, PathBuf)> = crl_files()
        .into_iter()
        .filter(|(label, _)| label.ends_with(".crl.pem") && label.contains("/crl/"))
        .collect();
    let mut failures = Vec::new();
    for oracle in &oracles {
        let mut checked = 0;
        for (label, path) in &pems {
            let pem = fs::read(path).unwrap_or_default();
            let files = vec![("c.pem".to_string(), pem)];
            // Each reader prints what it wrote back as it prints the
            // original, so the round trip loses nothing whatever a release
            // changed in the text form.
            let text = ["crl", "-in", "c.pem", "-text", "-noout"];
            let references = [
                output_of(&oracle.path, &text, &files),
                output_of(oxi_ssl(), &text, &files),
            ];
            for (writer, reader) in [
                (oxi_ssl(), oracle.path.as_path()),
                (oracle.path.as_path(), oxi_ssl()),
            ] {
                for (form, out) in [("DER", "w.der"), ("PEM", "w.pem")] {
                    let written = output_of(
                        writer,
                        &["crl", "-in", "c.pem", "-outform", form, "-out", out],
                        &files,
                    );
                    let Some(bytes) = written.files.get(out) else {
                        failures.push(format!("{label}: {} wrote no {form}", writer.display()));
                        continue;
                    };
                    let read = output_of(
                        reader,
                        &["crl", "-in", out, "-inform", form, "-text", "-noout"],
                        &[(out.to_string(), bytes.clone())],
                    );
                    checked += 1;
                    let reference = &references[usize::from(reader == oxi_ssl())];
                    if read.stdout != reference.stdout || read.status != Some(0) {
                        failures.push(format!(
                            "{label}: {form} from {} read by {}",
                            writer.display(),
                            reader.display()
                        ));
                    }
                }
            }
        }
        let delta_case = corpus().join("crl-gendelta.in");
        let mut files = Vec::new();
        case_files(&delta_case, "", &mut files);
        files.push((
            "RSA.pem".to_string(),
            fs::read(corpus().join("files").join("keys").join("RSA.pem")).unwrap_or_default(),
        ));
        let make = [
            "crl",
            "-in",
            "base.crl.pem",
            "-gendelta",
            "new.crl.pem",
            "-key",
            "RSA.pem",
            "-sha256",
            "-out",
            "d.pem",
        ];
        let ours = output_of(oxi_ssl(), &make, &files);
        let theirs = output_of(&oracle.path, &make, &files);
        let (Some(our_delta), Some(their_delta)) =
            (ours.files.get("d.pem"), theirs.files.get("d.pem"))
        else {
            failures.push(format!(
                "gendelta: oxi-ssl {} / {} {}",
                ours.show(),
                release(oracle),
                theirs.show()
            ));
            continue;
        };
        if our_delta != their_delta {
            failures.push(format!(
                "gendelta: the deltas differ from {}",
                release(oracle)
            ));
        }
        for (verifier, delta) in [(oracle.path.as_path(), our_delta), (oxi_ssl(), their_delta)] {
            let mut with_delta = files.clone();
            with_delta.push(("d.pem".to_string(), delta.clone()));
            let verified = output_of(
                verifier,
                &[
                    "crl", "-in", "d.pem", "-verify", "-CAfile", "ca.pem", "-noout",
                ],
                &with_delta,
            );
            checked += 1;
            if verified.status != Some(0) || verified.stderr != b"verify OK\n" {
                failures.push(format!(
                    "gendelta: {} does not verify the delta: {}",
                    verifier.display(),
                    verified.show()
                ));
            }
        }
        println!(
            "crl round trips: {checked} checked with {}",
            release(oracle)
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Each side writes every DH parameter file of the key fixtures, and
/// parameters `dhparam` generates, in PEM and DER, and the other reads
/// them, checks them and prints them as the oracle prints the original.
#[test]
fn dh_parameters_round_trip() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP dhparam round trips: no oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let keys = corpus().join("files").join("keys");
    let mut sources: Vec<(String, Vec<u8>)> = files_under(&keys, ".params.pem")
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            (name, fs::read(&path).unwrap_or_default())
        })
        .collect();
    for (bits, generator) in [("512", "-2"), ("1024", "-5")] {
        let made = output_of(
            oxi_ssl(),
            &["dhparam", "-quiet", generator, "-out", "g.pem", bits],
            &[],
        );
        let pem = made.files.get("g.pem").cloned().unwrap_or_default();
        assert!(!pem.is_empty(), "dhparam {bits}: {}", made.show());
        sources.push((format!("generated-{bits}{generator}"), pem));
    }
    let mut failures = Vec::new();
    for oracle in &oracles {
        let mut checked = 0;
        for (label, pem) in &sources {
            let files = vec![("p.pem".to_string(), pem.clone())];
            let check = ["dhparam", "-in", "p.pem", "-check", "-text", "-noout"];
            let references = [
                output_of(&oracle.path, &check, &files),
                output_of(oxi_ssl(), &check, &files),
            ];
            let reference = &references[0];
            if reference.status != Some(0) {
                failures.push(format!(
                    "{label}: {} refuses it: {}",
                    release(oracle),
                    reference.show()
                ));
                continue;
            }
            for (writer, reader) in [
                (oxi_ssl(), oracle.path.as_path()),
                (oracle.path.as_path(), oxi_ssl()),
            ] {
                for (form, out) in [("DER", "w.der"), ("PEM", "w.pem")] {
                    let written = output_of(
                        writer,
                        &["dhparam", "-in", "p.pem", "-outform", form, "-out", out],
                        &files,
                    );
                    let Some(bytes) = written.files.get(out) else {
                        failures.push(format!(
                            "{label}: {} wrote no {form}: {}",
                            writer.display(),
                            written.show()
                        ));
                        continue;
                    };
                    let read = output_of(
                        reader,
                        &[
                            "dhparam", "-in", out, "-inform", form, "-check", "-text", "-noout",
                        ],
                        &[(out.to_string(), bytes.clone())],
                    );
                    checked += 1;
                    if read != references[usize::from(reader == oxi_ssl())] {
                        failures.push(format!(
                            "{label}: {form} from {} read by {}: {}",
                            writer.display(),
                            reader.display(),
                            read.show()
                        ));
                    }
                }
            }
        }
        println!(
            "dhparam round trips: {checked} checked with {}",
            release(oracle)
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The text form of checked DH parameters without the lines of `p`'s
/// digits, which differ between any two generated primes.
fn without_prime(text: &[u8]) -> String {
    String::from_utf8_lossy(text)
        .lines()
        .filter(|line| {
            let digits = line.trim_start();
            line.len() - digits.len() < 8
                || !digits
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b':')
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Safe-prime parameters each side generates, for each generator and a
/// few lengths: the other side and each oracle load and check them (`-check`
/// tests that `p` and `(p - 1) / 2` are prime and that the generator suits
/// `p`), and their text forms agree but for `p`, the private length
/// OpenSSL records included. The time each side takes is printed.
#[test]
fn dh_generation_agrees() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP dhparam generation: no oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let check = ["dhparam", "-in", "p.pem", "-check", "-text", "-noout"];
    let mut failures = Vec::new();
    let mut checked = 0;
    for (bits, generator) in [
        ("512", "-2"),
        ("512", "-3"),
        ("512", "-5"),
        ("600", "-2"),
        ("1024", "-2"),
        ("1024", "-5"),
    ] {
        let generate = ["dhparam", "-quiet", generator, "-out", "p.pem", bits];
        let mut made = Vec::new();
        for binary in std::iter::once(oxi_ssl()).chain(oracles.iter().map(|o| o.path.as_path())) {
            let start = Instant::now();
            let output = output_of(binary, &generate, &[]);
            let took = start.elapsed();
            let Some(pem) = output.files.get("p.pem").filter(|pem| !pem.is_empty()) else {
                failures.push(format!(
                    "{} {bits} {generator}: {}",
                    binary.display(),
                    output.show()
                ));
                continue;
            };
            eprintln!(
                "dhparam {bits} {generator}: {} took {:.2} s",
                binary.display(),
                took.as_secs_f64()
            );
            made.push((binary, pem.clone()));
        }
        let mut forms = Vec::new();
        for (writer, pem) in &made {
            let files = vec![("p.pem".to_string(), pem.clone())];
            for reader in std::iter::once(oxi_ssl()).chain(oracles.iter().map(|o| o.path.as_path()))
            {
                let read = output_of(reader, &check, &files);
                checked += 1;
                if read.status != Some(0) || read.stderr != b"DH parameters appear to be ok.\n" {
                    failures.push(format!(
                        "{bits} {generator} from {} checked by {}: {}",
                        writer.display(),
                        reader.display(),
                        read.show()
                    ));
                }
                forms.push((writer.display().to_string(), without_prime(&read.stdout)));
            }
        }
        if let Some((_, first)) = forms.first() {
            for (writer, form) in &forms {
                if form != first {
                    failures.push(format!(
                        "{bits} {generator}: the text of {writer}'s parameters differs:\n{form}\nfrom\n{first}"
                    ));
                }
            }
        }
    }
    println!("dhparam generation: {checked} checks");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
