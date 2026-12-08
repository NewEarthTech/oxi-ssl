//! Replays the recorded corpus in `rust/app-cases/` against the `oxi-ssl`
//! binary this package builds, as `rust-anything app replay` replays it, so
//! `cargo test` checks every case without that tool.
//!
//! Each case is a trycmd file set recorded from `openssl` 4.1.1. A case runs
//! in a folder of its own, made from the snapshots the recording names as
//! fresh (`files/keys/`) and the case's `.in/` folder, with its `.stdin` on
//! standard input. Then its exit code, its stdout and stderr, and every file
//! it wrote or changed must match the recording: a file that is UTF-8, and
//! both streams unless the case says its stdout is binary, are compared after
//! the normalizers of `rust-anything.json` turn the parts that change between
//! runs into `[..]`, and anything else byte for byte. A case whose
//! behavior is the platform's, such as a folder opened as a file, is listed
//! in `platforms.jsonl` with the platforms it holds on and why; elsewhere it
//! is skipped, and the skip is printed with that reason.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use regex::bytes::Regex;

/// The corpus, from this package's folder.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust/app-cases")
}

/// What the corpus's `rust-anything.json` says about every case.
struct Settings {
    /// Each normalizer, in the order replay applies them.
    normalizers: Vec<Regex>,
    /// The snapshots under `files/` copied into each case's folder.
    fresh: Vec<String>,
    timeout: Duration,
}

fn settings() -> Settings {
    let path = corpus().join("rust-anything.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let json: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let normalizers = json["normalizers"]
        .as_object()
        .unwrap_or_else(|| panic!("{}: no normalizers", path.display()))
        .values()
        .map(|pattern| {
            let pattern = pattern.as_str().unwrap_or_default();
            Regex::new(pattern).unwrap_or_else(|err| panic!("{pattern}: {err}"))
        })
        .collect();
    let fresh = json["fresh"]
        .as_array()
        .map(|paths| {
            paths
                .iter()
                .filter_map(|path| path.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let timeout = Duration::from_secs(json["timeout_secs"].as_u64().unwrap_or(30));
    Settings {
        normalizers,
        fresh,
        timeout,
    }
}

/// One case, from its `.toml` file.
#[derive(Debug, Default)]
struct Case {
    name: String,
    args: Vec<String>,
    status: i32,
    /// The case's `.in/` folder, copied into its working folder.
    base: Option<String>,
    env: Vec<(String, String)>,
    /// The recording took stdout for binary data, so neither stream was
    /// normalized.
    binary: bool,
}

/// A value of the TOML subset the recorder writes.
#[derive(Debug)]
enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<String>),
}

/// Reads the TOML the recorder writes: one `dotted.key = value` a line,
/// where a value is a basic, multi-line, or literal string, an integer, a
/// boolean, or an array of strings. Anything else fails the test.
fn read_toml(text: &str) -> Vec<(String, Value)> {
    let mut chars = text.chars().peekable();
    let mut entries = Vec::new();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            return entries;
        }
        let key: String = std::iter::from_fn(|| chars.next_if(|&c| c != '=')).collect();
        chars.next();
        while chars.next_if(|&c| c == ' ').is_some() {}
        let value = match chars.peek() {
            Some('[') => {
                chars.next();
                let mut items = Vec::new();
                loop {
                    while chars.next_if(|&c| c.is_whitespace() || c == ',').is_some() {}
                    if chars.next_if_eq(&']').is_some() {
                        break;
                    }
                    items.push(read_string(&mut chars));
                }
                Value::Array(items)
            }
            Some('"' | '\'') => Value::Str(read_string(&mut chars)),
            _ => {
                let word: String = std::iter::from_fn(|| chars.next_if(|&c| c != '\n')).collect();
                match word.trim() {
                    "true" => Value::Bool(true),
                    "false" => Value::Bool(false),
                    number => Value::Int(
                        number
                            .parse()
                            .unwrap_or_else(|err| panic!("{key}: {number}: {err}")),
                    ),
                }
            }
        };
        entries.push((key.trim().to_string(), value));
    }
}

/// One TOML string of any of the four kinds.
fn read_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let quote = chars.next().unwrap_or_default();
    let mut rest: String = chars.clone().take(2).collect();
    let multi_line = rest == format!("{quote}{quote}");
    if multi_line {
        chars.next();
        chars.next();
        // A newline right after the opening quotes is not part of the string.
        chars.next_if_eq(&'\n');
    }
    let mut out = String::new();
    loop {
        let c = chars
            .next()
            .unwrap_or_else(|| panic!("unterminated string {out:?}"));
        if c == quote {
            if !multi_line {
                return out;
            }
            rest = chars.clone().take(2).collect();
            if rest == format!("{quote}{quote}") {
                chars.next();
                chars.next();
                return out;
            }
            out.push(c);
        } else if c == '\\' && quote == '"' {
            let escaped = chars.next().unwrap_or_default();
            match escaped {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                'e' => out.push('\u{1b}'),
                '"' | '\\' => out.push(escaped),
                'u' | 'U' => {
                    let digits: String = chars.take(if escaped == 'u' { 4 } else { 8 }).collect();
                    let code = u32::from_str_radix(&digits, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .unwrap_or_else(|| panic!("bad escape \\{escaped}{digits}"));
                    out.push(code);
                }
                other => panic!("unsupported escape \\{other}"),
            }
        } else {
            out.push(c);
        }
    }
}

fn read_case(path: &Path) -> Case {
    let text = fs::read_to_string(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let mut case = Case {
        name: path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default(),
        ..Case::default()
    };
    for (key, value) in read_toml(&text) {
        match (key.as_str(), value) {
            ("args", Value::Array(args)) => case.args = args,
            ("status.code", Value::Int(code)) => {
                case.status = i32::try_from(code).unwrap_or(i32::MAX);
            }
            ("fs.base", Value::Str(base)) => case.base = Some(base),
            (key, Value::Str(value)) if key.starts_with("env.add.") => {
                case.env.push((key["env.add.".len()..].to_string(), value));
            }
            ("binary", Value::Bool(binary)) => case.binary = binary,
            ("bin.name" | "fs.sandbox", _) => {}
            (key, value) => panic!("{}: unexpected {key} = {value:?}", path.display()),
        }
    }
    case
}

/// The platforms a case holds on, when it does not hold on every one.
#[derive(Clone, Copy, Debug)]
enum Only {
    Unix,
    Linux,
}

impl Only {
    fn here(self) -> bool {
        match self {
            Self::Unix => cfg!(unix),
            Self::Linux => cfg!(target_os = "linux"),
        }
    }
}

/// The cases `platforms.jsonl` marks, by name: the platforms each holds on
/// and why it holds nowhere else.
fn platforms() -> BTreeMap<String, (Only, String)> {
    let path = corpus().join("platforms.jsonl");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let row: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("{}: {line}: {err}", path.display()));
            let only = match row["only"].as_str() {
                Some("unix") => Only::Unix,
                Some("linux") => Only::Linux,
                other => panic!("{}: {line}: unknown platform {other:?}", path.display()),
            };
            let field = |name: &str| {
                row[name]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| panic!("{}: {line}: no {name}", path.display()))
                    .to_string()
            };
            (field("name"), (only, field("why")))
        })
        .collect()
}

/// Every file under `dir`, by its path relative to `dir` with `/` between
/// the names, with its bytes.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // The recorder keeps no symbolic link, such as the hash links
            // `rehash` makes, so a replay compares none.
            if entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, files);
            } else if let Ok(bytes) = fs::read(&path) {
                let relative = path
                    .strip_prefix(root)
                    .map(|relative| {
                        relative
                            .components()
                            .map(|part| part.as_os_str().to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                            .join("/")
                    })
                    .unwrap_or_default();
                files.insert(relative, bytes);
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(dir, dir, &mut files);
    files
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap_or_else(|err| panic!("{}: {err}", to.display()));
    let entries = fs::read_dir(from).unwrap_or_else(|err| panic!("{}: {err}", from.display()));
    for entry in entries.flatten() {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target)
                .unwrap_or_else(|err| panic!("{}: {err}", entry.path().display()));
        }
    }
}

/// `bytes` as replay compares them: UTF-8 text after every normalizer has
/// replaced what it matches with `[..]`, and anything else as it is.
fn normalize(settings: &Settings, bytes: &[u8]) -> Vec<u8> {
    if std::str::from_utf8(bytes).is_err() {
        return bytes.to_vec();
    }
    settings
        .normalizers
        .iter()
        .fold(bytes.to_vec(), |text, normalizer| {
            normalizer.replace_all(&text, &b"[..]"[..]).into_owned()
        })
}

/// What one run of the binary did.
struct Run {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Runs the binary in `dir` with the case's arguments, environment, and
/// stdin, and kills it after `timeout`.
fn run(case: &Case, dir: &Path, stdin: Vec<u8>, timeout: Duration) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxi-ssl"))
        .args(&case.args)
        .envs(case.env.iter().map(|(name, value)| (name, value)))
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{}: spawn: {err}", case.name));
    let mut input = child.stdin.take();
    let writer = std::thread::spawn(move || {
        if let Some(input) = input.as_mut() {
            // A command that does not read stdin closes the pipe early.
            let _ = input.write_all(&stdin);
        }
    });
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(stream) = stdout.as_mut() {
            let _ = stream.read_to_end(&mut bytes);
        }
        bytes
    });
    let err = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(stream) = stderr.as_mut() {
            let _ = stream.read_to_end(&mut bytes);
        }
        bytes
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(2)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let _ = writer.join();
    Run {
        status,
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    }
}

/// The differences between the case's run and its recording, one line each.
fn replay(settings: &Settings, case: &Case, scratch: &Path) -> Vec<String> {
    let corpus = corpus();
    let dir = scratch.join(&case.name);
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    for fresh in &settings.fresh {
        copy_tree(&corpus.join("files").join(fresh), &dir.join(fresh));
    }
    if let Some(base) = &case.base {
        copy_tree(&corpus.join(base), &dir);
    }
    let before = snapshot(&dir);
    let stdin = fs::read(corpus.join(format!("{}.stdin", case.name))).unwrap_or_default();
    let ran = run(case, &dir, stdin, settings.timeout);
    let after = snapshot(&dir);
    let recorded = |extension: &str| {
        let path = corpus.join(format!("{}.{extension}", case.name));
        fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
    };
    let shown = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes);
        let mut short: String = text.chars().take(300).collect();
        if short.len() < text.len() {
            short.push_str("...");
        }
        format!("{short:?}")
    };
    let mut differences = Vec::new();
    if ran.status != Some(case.status) {
        differences.push(format!(
            "exit code {:?}, recorded {}",
            ran.status, case.status
        ));
    }
    for (stream, actual) in [("stdout", &ran.stdout), ("stderr", &ran.stderr)] {
        let expected = recorded(stream);
        let actual = if case.binary {
            actual.clone()
        } else {
            normalize(settings, actual)
        };
        if actual != expected {
            differences.push(format!(
                "{stream} {}, recorded {}",
                shown(&actual),
                shown(&expected)
            ));
        }
    }
    let written: BTreeMap<&String, &Vec<u8>> = after
        .iter()
        .filter(|(path, bytes)| before.get(*path) != Some(*bytes))
        .collect();
    let out_dir = corpus.join(format!("{}.out", case.name));
    let expected_files = snapshot(&out_dir);
    for (path, bytes) in &written {
        match expected_files.get(*path) {
            None => differences.push(format!("wrote {path}, which the recording did not")),
            Some(expected) => {
                let actual = normalize(settings, bytes);
                if &actual != expected {
                    differences.push(format!(
                        "file {path} {}, recorded {}",
                        shown(&actual),
                        shown(expected)
                    ));
                }
            }
        }
    }
    for path in expected_files.keys() {
        if !written.contains_key(path) {
            differences.push(format!("did not write {path}"));
        }
    }
    for path in before.keys() {
        if !after.contains_key(path) {
            differences.push(format!("removed {path}"));
        }
    }
    fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    differences
}

#[test]
fn every_recorded_case_replays() {
    let settings = settings();
    let mut cases: Vec<Case> = fs::read_dir(corpus())
        .unwrap_or_else(|err| panic!("{}: {err}", corpus().display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "toml")
        })
        .map(|path| read_case(&path))
        .collect();
    cases.sort_by(|a, b| a.name.cmp(&b.name));
    let listed = fs::read_to_string(corpus().join("cases.jsonl"))
        .map(|text| text.lines().filter(|line| !line.trim().is_empty()).count())
        .unwrap_or(0);
    assert_eq!(
        cases.len(),
        listed,
        "cases.jsonl lists {listed} cases but {} are recorded: run scripts/cli-cases.sh",
        cases.len()
    );
    let platforms = platforms();
    for name in platforms.keys() {
        assert!(
            cases.iter().any(|case| case.name == *name),
            "platforms.jsonl marks {name}, which is not recorded"
        );
    }
    let mut skips = Vec::new();
    let mut runs = Vec::new();
    for case in &cases {
        match platforms.get(&case.name) {
            Some((only, why)) if !only.here() => skips.push(format!("{}: {why}", case.name)),
            _ => runs.push(case),
        }
    }
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("corpus");
    let next = AtomicUsize::new(0);
    let failures = Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some(case) = runs.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let differences = replay(&settings, case, &scratch);
                    if !differences.is_empty() {
                        failures
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(format!(
                                "{} ({}):\n    {}",
                                case.name,
                                case.args.join(" "),
                                differences.join("\n    ")
                            ));
                    }
                }
            });
        }
    });
    let failures = failures
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    skips.sort();
    for skip in &skips {
        eprintln!("SKIP {skip}");
    }
    eprintln!(
        "corpus: {} of {} cases replayed, {} skipped",
        runs.len() - failures.len(),
        cases.len(),
        skips.len()
    );
    assert!(
        failures.is_empty(),
        "{} cases differ from their recording:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
