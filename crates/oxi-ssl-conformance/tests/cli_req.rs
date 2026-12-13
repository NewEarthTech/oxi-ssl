//! Differential tests of the `oxi-ssl req` command against the `openssl`
//! oracles.
//!
//! - Every `req` case of the recorded corpus (`rust/app-cases/req-*`:
//!   options and their refusals, prompts, configuration sections, string
//!   masks, new keys, certificates, and the text form of both oracles'
//!   requests of every key family), and the pending `req` lines the
//!   corpus cannot normalize, run through `oxi-ssl` and each oracle live.
//! - `-text`, `-verify` and the printing options go through every request
//!   fixture of `x509-csr/` from both oracles, PEM and DER.
//! - Round trips: requests and certificates `oxi-ssl` makes from a key of
//!   every family are read and verified by each oracle (`req -verify`,
//!   `x509 -text`, `verify`), and the oracle's by `oxi-ssl`; where the
//!   signature is deterministic both make the same bytes. Keys `-newkey`
//!   makes at random, encrypted or not, are read by the other side.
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

use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

const THREADS: usize = 4;

/// Runs that differ from 4.1.1 by design, by label (a trailing `*`
/// matches a prefix), with the rule behind oxi-ssl's answer.
const DIFFERENCES: &[(&str, &str)] = &[
    ("pending-req-x509v1*", X509_V1),
    ("pending-req-serial-*", SERIAL),
    ("pending-req-subj-empty-x509", EMPTY_ISSUER),
    ("pending-req-cipher-des3", CIPHERS),
    ("pending-req-cipher-des3-wrap", DES3_WRAP),
    ("pending-req-cipher-sm4", SM4),
    ("pending-req-providers-base", PROVIDERS),
    ("pending-req-propquery-new-fips-yes", PROPQUERY_SIGN),
    ("pending-req-challenge-*", CHALLENGE),
    ("pending-req-x509-precert-der", POISON),
    ("pending-req-precert-text", POISON),
    ("pending-req-vfyopt-distid", VFYOPT),
    ("pending-req-writerand", RANDFILE),
    ("pending-req-newkey-dsa", DSA),
    ("pending-req-crafted-*", CRAFTED),
    ("pending-req-sigopt-*", PURE),
    ("pending-req-md5", MD5),
];

const X509_V1: &str = "the X.509 library writes version 3 certificates only";
const SERIAL: &str = "RFC 5280 section 4.1.2.2: a serial number is positive and at most 20 octets, and the library refuses to sign another";
const EMPTY_ISSUER: &str = "RFC 5280 section 4.1.2.4: the issuer is not empty, and the library refuses to sign a certificate whose issuer is";
const CIPHERS: &str = "the new key is random and written under a random salt and IV, so the key file and the request differ each run";
const DES3_WRAP: &str = "4.1.1 aborts with heap corruption after it writes the key under PBES2 with the Triple DES key wrap, before the request; oxi-ssl writes both";
const SM4: &str = "SM4 is tier 4 (ADR 0008): 4.1.1 writes the key under PBES2 with SM4, oxi-ssl leaves -keyout empty as for every cipher PBES2 does not run";
const PROVIDERS: &str = "ADR 0012: oxi-ssl has one fixed set of algorithms, those of the default provider, so -provider base changes nothing here, where 4.1.1, with its base provider alone, cannot fetch the request's signature algorithm and warns";
const PROPQUERY_SIGN: &str = "ADR 0012's amendment places it in 1.0, not done yet: under a -propquery that matches no algorithm 4.1.1 cannot fetch the signature algorithm and stops, where oxi-ssl signs";
const CHALLENGE: &str = "RFC 2985 section 5.4.1: challengePassword is a DirectoryString that SHOULD be a PrintableString and else a UTF8String, where the oracle writes an IA5String, no DirectoryString; under nombstr, which allows no UTF8String, oxi-ssl refuses the value";
const CRAFTED: &str = "the request breaks a rule of RFC 2985, RFC 2986, RFC 5280, RFC 8410 or X.690's DER, the one its pending line names, and the X.509 library refuses to read it";
const PURE: &str = "RFC 8410 section 1, RFC 9881 section 3 and RFC 9909 section 1 sign certificates and requests with pure EdDSA, ML-DSA and SLH-DSA and the empty context, so oxi-ssl refuses a -sigopt that asks for another signature";
const MD5: &str = "RFC 6151 section 2: MD5 is no longer acceptable for digital signatures, and the X.509 library has no MD5 signature algorithm";
const POISON: &str = "RFC 6962 section 3.1: the poison's extnValue is the DER of NULL, which the oracle leaves empty";
const VFYOPT: &str = "-vfyopt distid sets an SM2 distinguishing ID, which 4.1.1 takes and which then fails the self-signature of any other algorithm; SM2 is tier 4 (ADR 0008), so oxi-ssl refuses it as it refuses every -vfyopt";
const RANDFILE: &str = "-writerand writes 1,024 fresh random bytes each run, so the files differ";
const DSA: &str = "oxi-ssl has no DSA";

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
            .status_within(oxi_ssl_conformance::BUILD_DEADLINE)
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
        .join("cli_req")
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

/// How long one run may take: SLH-DSA's slowest sets sign in seconds.
const DEADLINE: Duration = Duration::from_secs(120);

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

/// Every `req` case of the corpus that runs on this platform, and how many
/// `platforms.jsonl` keeps to other platforms.
fn corpus_runs() -> (Vec<Run>, usize) {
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
                    .is_some_and(|name| name.starts_with("req-"))
        })
        .collect();
    names.sort();
    let mut runs = Vec::new();
    let mut elsewhere = 0;
    for toml in names {
        let stem = toml.with_extension("");
        let label = stem
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !cfg!(unix) && platforms.contains(&format!("\"name\": \"{label}\"")) {
            elsewhere += 1;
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
    (runs, elsewhere)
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

/// The `req` lines of `pending.jsonl`, which the corpus does not hold:
/// those whose output the normalizers cannot take apart, and those the
/// differences list. Their `files` are plain text with no `"` inside.
fn pending_runs() -> Vec<Run> {
    let text = fs::read_to_string(corpus().join("pending.jsonl")).unwrap_or_default();
    let mut runs = Vec::new();
    for line in text.lines() {
        let Some(name) = json_string(line, "name") else {
            continue;
        };
        if !name.starts_with("req-") {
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

#[test]
fn every_req_corpus_case_matches_the_oracles() {
    let (runs, elsewhere) = corpus_runs();
    // The floor counts every case, so a platform that runs fewer of them
    // still checks that the whole corpus is there.
    assert!(
        runs.len() + elsewhere > 250,
        "{} req cases, {elsewhere} for other platforms",
        runs.len()
    );
    compare("req corpus cases", &runs);
}

#[test]
fn pending_req_lines_differ_only_as_listed() {
    let runs = pending_runs();
    assert!(runs.len() >= 15, "{} pending req lines", runs.len());
    compare("req pending lines", &runs);
}

/// Every request file of `x509-csr/`, from both oracles.
fn request_files() -> Vec<(String, PathBuf)> {
    let root = vectors_dir().join("oracle");
    let mut found = Vec::new();
    for release in ["4.1.1", "3.5.10"] {
        walk(&root.join(release).join("x509-csr"), &mut |path| {
            let name = path.to_string_lossy();
            if name.ends_with(".csr.pem") || name.ends_with(".csr.der") {
                let label = path
                    .strip_prefix(&root)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                found.push((label, path.to_path_buf()));
            }
        });
    }
    found
}

fn walk(dir: &Path, visit: &mut dyn FnMut(&Path)) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk(&path, visit);
        } else {
            visit(&path);
        }
    }
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

#[test]
fn every_request_fixture_prints_alike() {
    let mut runs = Vec::new();
    for (label, path) in request_files() {
        let contents = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let der = label.ends_with(".der");
        let name = if der { "r.der" } else { "r.pem" };
        let form: &[&str] = if der { &["-inform", "DER"] } else { &[] };
        let mut text = strings(&["req", "-in", name]);
        text.extend(strings(form));
        text.extend(strings(&["-text", "-noout", "-verify"]));
        let mut prints = strings(&["req", "-in", name]);
        prints.extend(strings(form));
        prints.extend(strings(&[
            "-subject", "-pubkey", "-modulus", "-nameopt", "RFC2253", "-outform", "DER", "-out",
            "o.der",
        ]));
        for (kind, args) in [("text", text), ("prints", prints)] {
            runs.push(Run {
                label: format!("{label} {kind}"),
                args,
                stdin: Vec::new(),
                files: vec![(name.to_string(), contents.clone())],
                env: Vec::new(),
            });
        }
    }
    assert!(runs.len() >= 400, "{} fixture runs", runs.len());
    compare("request fixtures", &runs);
}

/// A key family: its key file in `keys/`, and the `-sigopt` that makes its
/// signatures deterministic, `None` when they are random whatever is set.
const FAMILIES: &[(&str, Option<&str>)] = &[
    ("ED25519", Some("")),
    ("ED448", Some("")),
    ("ML-DSA-44", Some("deterministic:1")),
    ("ML-DSA-65", Some("deterministic:1")),
    ("ML-DSA-87", Some("deterministic:1")),
    ("SLH-DSA-SHA2-128s", Some("deterministic:1")),
    ("SLH-DSA-SHAKE-192f", Some("deterministic:1")),
    ("SLH-DSA-SHA2-256f", Some("deterministic:1")),
    ("P-256", Some("nonce-type:1")),
    ("P-384", Some("nonce-type:1")),
    ("P-521", Some("nonce-type:1")),
    ("RSA", Some("")),
    ("RSA-PSS", None),
];

const EXTENSIONS: &str = "[req]\nx509_extensions = v3\nreq_extensions = asked\n\
    [v3]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, digitalSignature\n\
    subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\n\
    [asked]\nsubjectAltName = DNS:asked.example, IP:192.0.2.7\nextendedKeyUsage = serverAuth\n\
    [leaf]\nbasicConstraints = CA:FALSE\nsubjectKeyIdentifier = hash\n\
    authorityKeyIdentifier = keyid, issuer\nsubjectAltName = DNS:leaf.example\n";

/// The arguments that sign with `family`'s key deterministically, when it
/// can.
fn sign_args(sigopt: Option<&str>) -> Vec<String> {
    match sigopt {
        Some(opt) if !opt.is_empty() => strings(&["-sigopt", opt]),
        _ => Vec::new(),
    }
}

/// What a check by the other side found wrong, if anything.
fn expect(
    what: &str,
    printed: &Printed,
    ok: impl Fn(&Printed) -> bool,
    failures: &mut Vec<String>,
) {
    if !ok(printed) {
        failures.push(format!("{what}: {}", printed.show()));
    }
}

/// Makes a request, a self-signed certificate and a CA-signed certificate
/// of every family with `maker`, in `dir`, and checks each with `checker`.
/// Returns the files made, by name.
fn make_and_check(
    maker: &Path,
    checker: &Path,
    who: &str,
    failures: &mut Vec<String>,
) -> BTreeMap<String, Vec<u8>> {
    let dir = folder(&[("e.cnf".to_string(), EXTENSIONS.as_bytes().to_vec())]);
    let mut made = BTreeMap::new();
    let dates = [
        "-set_serial",
        "10",
        "-not_before",
        "20260101000000Z",
        "-not_after",
        "20360101000000Z",
    ];
    for (family, sigopt) in FAMILIES {
        let key = format!("keys/{family}.pem");
        let mut request = strings(&["req", "-new", "-key", &key, "-config", "e.cnf"]);
        request.extend(strings(&["-subj", &format!("/C=US/O=oxi-ssl/CN={family}")]));
        request.extend(sign_args(*sigopt));
        request.extend(strings(&["-out", &format!("{family}.csr")]));
        let mut root = strings(&["req", "-x509", "-key", &key, "-config", "e.cnf"]);
        root.extend(strings(&["-subj", &format!("/CN={family} root")]));
        root.extend(strings(&dates));
        root.extend(sign_args(*sigopt));
        root.extend(strings(&["-out", &format!("{family}.root.pem")]));
        let mut leaf = strings(&["req", "-new", "-key", "keys/ED448.pem", "-config", "e.cnf"]);
        leaf.extend(strings(&["-subj", &format!("/CN={family} leaf")]));
        leaf.extend(strings(&[
            "-CA",
            &format!("{family}.root.pem"),
            "-CAkey",
            &key,
        ]));
        leaf.extend(strings(&["-extensions", "leaf"]));
        leaf.extend(strings(&dates));
        leaf.extend(sign_args(*sigopt));
        leaf.extend(strings(&["-out", &format!("{family}.leaf.pem")]));
        for args in [request, root, leaf] {
            let printed = run_in(maker, &dir, &args, b"", &[]);
            expect(
                &format!("{who} {}", args.join(" ")),
                &printed,
                |p| p.status == Some(0),
                failures,
            );
            made.extend(printed.files);
        }
        let csr = format!("{family}.csr");
        expect(
            &format!("{who}'s {csr} read by the other"),
            &run_in(
                checker,
                &dir,
                &strings(&["req", "-in", &csr, "-verify", "-noout"]),
                b"",
                &[],
            ),
            |p| {
                p.status == Some(0) && p.stdout == b"Certificate request self-signature verify OK\n"
            },
            failures,
        );
        let root = format!("{family}.root.pem");
        let leaf = format!("{family}.leaf.pem");
        expect(
            &format!("{who}'s {root} printed by the other"),
            &run_in(
                checker,
                &dir,
                &strings(&["x509", "-in", &root, "-noout", "-text"]),
                b"",
                &[],
            ),
            |p| p.status == Some(0) && p.stderr.is_empty(),
            failures,
        );
        let verify = strings(&[
            "verify",
            "-attime",
            "1800000000",
            "-CAfile",
            &root,
            &root,
            &leaf,
        ]);
        expect(
            &format!("{who}'s {root} and {leaf} verified by the other"),
            &run_in(checker, &dir, &verify, b"", &[]),
            |p| p.status == Some(0) && p.stdout == format!("{root}: OK\n{leaf}: OK\n").into_bytes(),
            failures,
        );
    }
    let _ = fs::remove_dir_all(&dir);
    made
}

/// Requests and certificates go both ways between oxi-ssl and each
/// oracle, and match byte for byte where the signature is deterministic.
#[test]
fn requests_and_certificates_round_trip() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP req round trips: no oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let mut failures = Vec::new();
    for oracle in &oracles {
        let name = release(oracle);
        let ours = make_and_check(oxi_ssl(), &oracle.path, "oxi-ssl", &mut failures);
        let theirs = make_and_check(&oracle.path, oxi_ssl(), &name, &mut failures);
        let mut same = 0;
        let mut compared = 0;
        for (file, bytes) in &ours {
            let family = file.split('.').next().unwrap_or_default();
            let deterministic = FAMILIES
                .iter()
                .any(|(name, sigopt)| *name == family && sigopt.is_some());
            if !deterministic {
                continue;
            }
            compared += 1;
            if theirs.get(file) == Some(bytes) {
                same += 1;
            } else if oracle.at_least(4, 1) {
                failures.push(format!("{file}: oxi-ssl's bytes differ from {name}'s"));
            }
        }
        println!(
            "req round trips with {name}: {} files each way, {same} of {compared} deterministic files byte for byte",
            ours.len()
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Keys `-newkey` makes at random, and the requests signed with them, are
/// read by the other side: plain, and encrypted under `-passout`.
#[test]
fn new_keys_round_trip() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP req new keys: no oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let algorithms = [
        "rsa:2048",
        "RSA-PSS",
        "ED25519",
        "ED448",
        "ML-DSA-65",
        "SLH-DSA-SHA2-128f",
    ];
    let ec = "ec:x509/p256.pem";
    let mut failures = Vec::new();
    let mut count = 0;
    for oracle in &oracles {
        for (maker, checker) in [
            (oxi_ssl(), oracle.path.as_path()),
            (oracle.path.as_path(), oxi_ssl()),
        ] {
            let dir = folder(&[]);
            for (index, algorithm) in algorithms.iter().chain([&ec]).enumerate() {
                for encrypted in [false, true] {
                    let key = format!("k{index}{encrypted}.pem");
                    let csr = format!("r{index}{encrypted}.pem");
                    let mut args = strings(&["req", "-newkey", algorithm, "-quiet"]);
                    args.extend(strings(&[
                        "-subj",
                        "/CN=new key",
                        "-keyout",
                        &key,
                        "-out",
                        &csr,
                    ]));
                    if encrypted {
                        args.extend(strings(&["-passout", "pass:secret pass"]));
                    } else {
                        args.push("-noenc".to_string());
                    }
                    let made = run_in(maker, &dir, &args, b"", &[]);
                    expect(
                        &format!("{} {}", maker.display(), args.join(" ")),
                        &made,
                        |p| p.status == Some(0) && p.stderr == b"-----\n",
                        &mut failures,
                    );
                    expect(
                        &format!("{csr} of {algorithm} verified"),
                        &run_in(
                            checker,
                            &dir,
                            &strings(&["req", "-in", &csr, "-verify", "-noout"]),
                            b"",
                            &[],
                        ),
                        |p| p.status == Some(0),
                        &mut failures,
                    );
                    let pkey = strings(&[
                        "pkey",
                        "-in",
                        &key,
                        "-passin",
                        "pass:secret pass",
                        "-pubout",
                    ]);
                    let public = run_in(checker, &dir, &pkey, b"", &[]);
                    let csr_key = run_in(
                        checker,
                        &dir,
                        &strings(&["req", "-in", &csr, "-pubkey", "-noout"]),
                        b"",
                        &[],
                    );
                    expect(
                        &format!("{key} of {algorithm} read"),
                        &public,
                        |p| p.status == Some(0) && p.stdout == csr_key.stdout,
                        &mut failures,
                    );
                    count += 1;
                }
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
    println!("req new keys: {count} keys made and read across");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The cipher a new key is encrypted with when `-cipher` names none, as
/// the oracle's `asn1parse` names the objects of each side's key file: the
/// salt and IV are random, so the corpus cannot see it.
#[test]
fn a_new_key_is_encrypted_as_the_oracle_encrypts_one() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP req key cipher: no oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let mut failures = Vec::new();
    for oracle in &oracles {
        let dir = folder(&[]);
        let objects = |maker: &Path, key: &str| {
            let args = strings(&[
                "req",
                "-newkey",
                "ED25519",
                "-passout",
                "pass:abcd",
                "-keyout",
                key,
                "-subj",
                "/CN=k",
                "-noout",
            ]);
            let made = run_in(maker, &dir, &args, b"", &[]);
            let parsed = run_in(
                &oracle.path,
                &dir,
                &strings(&["asn1parse", "-in", key]),
                b"",
                &[],
            );
            let names: Vec<String> = String::from_utf8_lossy(&parsed.stdout)
                .lines()
                .filter_map(|line| line.split_once("OBJECT            :"))
                .map(|(_, name)| name.trim().to_string())
                .collect();
            (made.status, names)
        };
        let ours = objects(oxi_ssl(), "ours.pem");
        let theirs = objects(&oracle.path, "theirs.pem");
        let _ = fs::remove_dir_all(&dir);
        if ours != theirs || !theirs.1.iter().any(|name| name == "aes-256-cbc") {
            failures.push(format!(
                "{}: oxi-ssl {ours:?}, oracle {theirs:?}",
                release(oracle)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Where the oracle reads a device for as long as it gives bytes (`-key`,
/// `-CA` and `-CAkey`), oxi-ssl stops at its input bound and says the
/// file holds no key; the oracles run only where they stop too: `-in` and
/// stdin, where they print their error stack before their own line, which
/// the corpus cannot hold. Stdin is /dev/zero too; the third field marks
/// the runs the oracles join.
#[cfg(unix)]
#[test]
fn reading_dev_zero_ends() {
    let runs: [(&[&str], &[u8], bool); 6] = [
        (
            &["req", "-in", "/dev/zero", "-noout"],
            b"error: unable to load X509 request from file '/dev/zero'\n",
            true,
        ),
        (
            &[
                "req",
                "-new",
                "-key",
                "/dev/zero",
                "-subj",
                "/CN=a",
                "-noout",
            ],
            b"Could not find or decode private key from /dev/zero\n",
            false,
        ),
        (
            &[
                "req",
                "-x509",
                "-in",
                "x509/leaf.csr",
                "-CA",
                "/dev/zero",
                "-set_serial",
                "1",
                "-noout",
            ],
            b"Could not find or decode issuer private key from -CA arg from /dev/zero\n",
            false,
        ),
        (
            &[
                "req",
                "-x509",
                "-in",
                "x509/leaf.csr",
                "-CA",
                "x509/ca.pem",
                "-CAkey",
                "/dev/zero",
                "-set_serial",
                "1",
                "-noout",
            ],
            b"Could not find or decode issuer private key from -CAkey arg from /dev/zero\n",
            false,
        ),
        (
            &["req", "-noout"],
            b"error: unable to load X509 request from file '(null)'\n",
            true,
        ),
        (
            &["req", "-in", "-", "-noout"],
            b"error: unable to load X509 request from file '-'\n",
            true,
        ),
    ];
    // Each binary, and whether its message must be the parity target's.
    let mut binaries = vec![(oxi_ssl().to_path_buf(), true)];
    let oracles = oracles();
    binaries.extend(
        oracles
            .iter()
            .map(|oracle| (oracle.path.clone(), oracle.at_least(4, 1))),
    );
    let mut failures = Vec::new();
    for (args, message, oracles_stop) in runs {
        for (binary, exact) in &binaries {
            if !oracles_stop && binary != oxi_ssl() {
                continue;
            }
            let dir = folder(&[]);
            let zero = fs::File::open("/dev/zero").unwrap_or_else(|err| panic!("/dev/zero: {err}"));
            let started = Instant::now();
            let child = Command::new(binary)
                .args(args)
                .current_dir(&dir)
                .env("OPENSSL_CONF", NO_CONFIG)
                .stdin(Stdio::from(zero))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
            let args: Vec<String> = strings(args);
            let output = finish(child, b"", binary, &args);
            let _ = fs::remove_dir_all(&dir);
            let warning =
                b"Warning: No -copy_extensions given; ignoring any extensions in the request\n";
            let stderr = without_stack(&output.stderr);
            let stderr = stderr.strip_prefix(&warning[..]).unwrap_or(&stderr);
            if output.status.code() != Some(1)
                || (*exact && stderr != message)
                || started.elapsed() > Duration::from_secs(60)
            {
                failures.push(format!(
                    "{} {}: exit {:?} after {:?}, stderr {}",
                    binary.display(),
                    args.join(" "),
                    output.status.code(),
                    started.elapsed(),
                    String::from_utf8_lossy(stderr)
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
