//! Differential tests of the `oxi-ssl x509` command, its configuration
//! files and its extension sections against the `openssl` oracles.
//!
//! - Every `x509` case of the recorded corpus (`rust/app-cases/x509-*`:
//!   options and their refusals, the text forms, conversion, trust
//!   settings, signing, and one case for each config(5) construct and
//!   each x509v3_config(5) line studied) runs through `oxi-ssl` and each
//!   oracle live, in a folder made as the corpus makes it.
//! - `-text`, and a run of every other printing option, go through every
//!   certificate fixture: `x509/` (the post-quantum chains and every
//!   signature family), `x509-path/`, `x509-crl/`, and one x509-limbo
//!   certificate in [`LIMBO_STRIDE`]; `every_limbo_certificate_prints_alike`
//!   (ignored) runs all 30,343.
//! - Each request fixture of `x509-csr/` is signed by a CA with each
//!   extension section of [`SECTIONS`], and the certificates compared as
//!   DER.
//! - GeneralNames of every form, valid and not, go through each printer
//!   that holds them (distribution points, their CRL issuers, name
//!   constraints, alternative names, access descriptions) in certificates
//!   the 4.1 oracle signs, printed with `-text`, `-purpose` and `-ext`.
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
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;

use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{ChildDeadline, CommandDeadline};
use oxi_ssl_conformance::{Oracle, oracles};

const THREADS: usize = 4;

/// One limbo certificate in this many is printed by default.
const LIMBO_STRIDE: usize = 25;

/// Runs where oxi-ssl prints otherwise than 4.1.1: the run's label
/// (a fixture path and `#text` or `#print`, exactly, or as a prefix when
/// it ends in `*`), and the rule.
const DIFFERENCES: &[(&str, &str)] = &[
    ("x509-path/certs/err-leaf-dup-*", DUPLICATE),
    (
        "x509-path/errors/duplicate-subject-alt-name/leaf.pem*",
        DUPLICATE,
    ),
    (
        "x509-path/errors/duplicate-unknown-extension/leaf.pem*",
        DUPLICATE,
    ),
    ("x509-path/certs/rv-ns-trailing-leaf.pem#print", TRAILING),
    ("x509-path/review/ns-trailing/leaf.pem#print", TRAILING),
    (
        "x509-path/certs/rv-int-eku-any-codesign-int.pem#print",
        ANY_EKU_CA,
    ),
    ("x509-path/certs/rv-int-eku-any-int.pem#print", ANY_EKU_CA),
    (
        "x509-path/review/int-eku-any-codesign/untrusted.pem#print",
        ANY_EKU_CA,
    ),
    (
        "x509-path/review/int-eku-any/untrusted.pem#print",
        ANY_EKU_CA,
    ),
    ("limbo/767#text", SCT_LIST),
    ("limbo/874#text", SCT_LIST),
    ("limbo/30310#text", SCT_LIST),
    ("limbo/30314#text", SCT_LIST),
    ("limbo/30317#text", SCT_LIST),
    ("limbo/30320#text", SCT_LIST),
    ("limbo/30321#text", SCT_LIST),
    ("limbo/30324#text", SCT_LIST),
    ("limbo/30326#text", SCT_LIST),
    ("limbo/30328#text", SCT_LIST),
    ("limbo/30331#text", SCT_LIST),
    ("limbo/30332#text", SCT_LIST),
    ("limbo/30334#text", SCT_LIST),
    ("limbo/30337#text", SCT_LIST),
    ("limbo/30338#text", SCT_LIST),
    ("limbo/30342#text", SCT_LIST),
    ("limbo/512#print", PROFILE_PURPOSE),
    ("limbo/749#print", PROFILE_PURPOSE),
    ("limbo/863#print", PROFILE_PURPOSE),
    ("limbo/876#print", PROFILE_PURPOSE),
    ("limbo/760#*", DUPLICATE),
    ("limbo/872#*", EXPLICIT_EC),
    ("limbo/873#*", EXPLICIT_EC),
    ("limbo/881#*", DSA),
    ("limbo/882#text", DSA),
    ("limbo/884#*", DSA),
    ("general-name#purpose/dp/edi-refused-*", EDI_PARTY),
    ("general-name#purpose/issuer/edi-refused-*", EDI_PARTY),
    ("general-name#purpose/nc/edi-refused-*", EDI_PARTY),
    ("general-name#purpose/san/edi-refused-*", EDI_PARTY),
    ("general-name#purpose/dp/dns-high", PROFILE_PURPOSE),
    ("general-name#purpose/issuer/dns-high", PROFILE_PURPOSE),
    ("general-name#purpose/nc/dns-high", PROFILE_PURPOSE),
    ("general-name#purpose/san/dns-high", PROFILE_PURPOSE),
    ("general-name#purpose/aia/dns-high", PROFILE_PURPOSE),
    ("general-name#purpose/nc/othername-smtp", SMTP_CONSTRAINT),
];

const SCT_LIST: &str = "the text form of a CT precertificate SCT list (RFC 6962) is not implemented; oxi-ssl prints the extension's octets, as for an extension it has no printer for";
const PROFILE_PURPOSE: &str = "the library refuses an empty extendedKeyUsage or keyUsage and a non-ASCII IA5String name, as RFC 5280 does, so -purpose reads the extension as absent or undecodable where the oracle reads it as written";
const EXPLICIT_EC: &str = "the key decoder takes named curves only (RFC 5480 section 2.1.1: specifiedCurve MUST NOT be used), so a key with explicit parameters does not load";
const DSA: &str = "oxi-ssl has no DSA: a DSA key does not load and a DSA signature prints as an unknown algorithm's";
const DUPLICATE: &str = "RFC 5280 section 4.2: a certificate MUST NOT include more than one instance of an extension, and the X.509 library refuses to read one that does; the oracle reads it";
const TRAILING: &str = "RFC 5280 section 4.1: extnValue holds the DER encoding of the value, and the library refuses a Netscape certificate type with octets after it, so -purpose judges it undecodable; the oracle ignores the octets";
const EDI_PARTY: &str = "the X.509 library reads an EDIPartyName's octets without decoding them, so one the oracle cannot decode (a party name of another string type, missing, or followed by octets, a BMPString of odd length, a name assigner alone) does not make -purpose answer -1 for the extension holding it; the text form decodes it as the oracle does";
const SMTP_CONSTRAINT: &str = "4.1.1 marks a certificate invalid when its name constraints hold an SmtpUTF8Mailbox otherName, so every purpose answers -1; the library reads the constraint, and its text prints alike";
const ANY_EKU_CA: &str = "4.1.1's -purpose refuses a CA whose extendedKeyUsage lists anyExtendedKeyUsage and not the purpose's usage, which its verify accepts (openssl-verification-options(1), \"Extended Key Usage\"); oxi-ssl answers as its path validation does";

/// The `oxi-ssl` binary, built on first use, as cli_verify.rs builds it.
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

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn corpus() -> PathBuf {
    repository().join("rust/app-cases")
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

fn is_stack_line(line: &[u8]) -> bool {
    let Some(end) = line.windows(7).position(|window| window == b":error:") else {
        return false;
    };
    end > 0 && line[..end].iter().all(u8::is_ascii_hexdigit)
}

/// One command line, the folder it runs in, and what it reads on stdin.
struct Run {
    label: String,
    args: Vec<String>,
    stdin: Vec<u8>,
    /// Files the run's folder starts with, beyond the fixture folders.
    files: Vec<(String, Vec<u8>)>,
    /// Whether the fixture folders are set up in the run's folder.
    fixtures: bool,
}

static SERIAL: AtomicUsize = AtomicUsize::new(0);

/// Links (or, off Unix, copies) `from` to `to`.
fn link_or_copy(from: &Path, to: &Path) {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(from, to)
            .unwrap_or_else(|err| panic!("{}: {err}", to.display()));
    }
    #[cfg(not(unix))]
    copy_tree(from, to);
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

/// Runs `x509 ARGS` with `binary` in a fresh folder: the corpus's
/// fixture folders (keys/ and verify/ linked, x509/ copied, since a run
/// writes its serial file), the run's files, and stdin.
fn run(binary: &Path, run: &Run) -> Printed {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_x509")
        .join(SERIAL.fetch_add(1, Ordering::Relaxed).to_string());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let files = corpus().join("files");
    if run.fixtures {
        link_or_copy(&files.join("keys"), &dir.join("keys"));
        link_or_copy(&files.join("verify"), &dir.join("verify"));
        copy_tree(&files.join("x509"), &dir.join("x509"));
    }
    for (name, contents) in &run.files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&path, contents).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    }
    let before: Vec<_> = fs::read_dir(&dir)
        .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
        .unwrap_or_default();
    let mut child = Command::new(binary)
        .arg("x509")
        .args(&run.args)
        .current_dir(&dir)
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    if let Some(mut stdin) = child.stdin.take() {
        let _ = std::io::Write::write_all(&mut stdin, &run.stdin);
    }
    let output = child
        .wait_with_output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
        if !before.contains(&entry.file_name()) && entry.path().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            files.insert(name, fs::read(entry.path()).unwrap_or_default());
        }
    }
    if run.fixtures {
        let serial = dir.join("x509/ca.srl");
        files.insert("x509/ca.srl".into(), fs::read(serial).unwrap_or_default());
    }
    let _ = fs::remove_dir_all(&dir);
    // The oracle prints its error stack on stderr, and in the text form on
    // stdout too (a key it cannot load); oxi-ssl prints none.
    let without_stack = |bytes: Vec<u8>| -> Vec<u8> {
        bytes
            .split_inclusive(|&byte| byte == b'\n')
            .filter(|line| !is_stack_line(line))
            .flatten()
            .copied()
            .collect()
    };
    Printed {
        status: output.status.code(),
        stdout: without_stack(output.stdout),
        stderr: without_stack(output.stderr),
        files,
    }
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

/// Every `x509` case of the corpus.
fn corpus_runs() -> Vec<Run> {
    let mut runs = Vec::new();
    let mut names: Vec<PathBuf> = fs::read_dir(corpus())
        .unwrap_or_else(|err| panic!("{}: {err}", corpus().display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension() == Some(OsStr::new("toml"))
                && path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|name| name.starts_with("x509-"))
        })
        .collect();
    names.sort();
    for toml in names {
        let text =
            fs::read_to_string(&toml).unwrap_or_else(|err| panic!("{}: {err}", toml.display()));
        let args_line = text
            .lines()
            .find(|line| line.starts_with("args = "))
            .unwrap_or_else(|| panic!("{}: no args", toml.display()));
        let mut args = toml_strings(args_line);
        assert_eq!(
            args.first().map(String::as_str),
            Some("x509"),
            "{}",
            toml.display()
        );
        args.remove(0);
        let stem = toml.with_extension("");
        let stdin = fs::read(stem.with_extension("stdin")).unwrap_or_default();
        let mut files = Vec::new();
        case_files(&stem.with_extension("in"), "", &mut files);
        runs.push(Run {
            label: stem
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            args,
            stdin,
            files,
            fixtures: true,
        });
    }
    runs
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
        let mut agree = 0;
        let mut explained_count = 0;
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
                    explained_count += 1;
                    println!("difference {}: {rule}", run.label);
                }
                None => failures.push(format!(
                    "{} (x509 {}):\n  oxi-ssl {}\n  {} {}",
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
                format!(", {explained_count} listed differences")
            } else {
                String::new()
            }
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_x509_corpus_case_matches_the_oracles() {
    compare("x509 corpus cases", &corpus_runs());
}

/// Every certificate file under the fixture folders, by label.
fn certificate_files() -> Vec<(String, PathBuf)> {
    let root = vectors_dir().join("oracle/4.1.1");
    let mut found = Vec::new();
    for folder in ["x509", "x509-path", "x509-crl"] {
        walk(&root.join(folder), &mut |path| {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let der = name.ends_with(".der");
            if !(name.ends_with(".pem") || der) || name.contains("crl") || name.contains("key") {
                return;
            }
            let bytes = fs::read(path).unwrap_or_default();
            let certificate = if der {
                bytes.first() == Some(&0x30)
            } else {
                bytes.windows(16).any(|w| w == b"CERTIFICATE-----")
                    && !bytes.windows(24).any(|w| w == b"CERTIFICATE REQUEST-----")
            };
            if certificate {
                let label = path
                    .strip_prefix(&root)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                found.push((label, path.to_path_buf()));
            }
        });
    }
    found.sort();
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

/// The DER of every x509-limbo certificate.
fn limbo_certificates() -> Vec<Vec<u8>> {
    let path = vectors_dir().join("x509-limbo/certs.kat");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    text.lines()
        .filter_map(|line| line.strip_prefix("der = "))
        .map(|hex| oxi_ssl_conformance::hex(hex).unwrap_or_default())
        .collect()
}

/// The printing options of the second run on each certificate.
const PRINTS: &[&str] = &[
    "-noout",
    "-subject",
    "-issuer",
    "-serial",
    "-dates",
    "-fingerprint",
    "-sha256",
    "-hash",
    "-issuer_hash",
    "-subject_hash_old",
    "-email",
    "-ocspid",
    "-ocsp_uri",
    "-purpose",
    "-pubkey",
    "-modulus",
    "-alias",
];

fn printing_runs(label: &str, name: &str, contents: Vec<u8>) -> Vec<Run> {
    let mut runs = Vec::new();
    let der = name.ends_with(".der");
    for (suffix, options) in [("text", &["-noout", "-text"][..]), ("print", PRINTS)] {
        let mut args = vec!["-in".to_string(), name.to_string()];
        if der {
            args.extend(["-inform".to_string(), "DER".to_string()]);
        }
        args.extend(options.iter().map(|option| (*option).to_string()));
        runs.push(Run {
            label: format!("{label}#{suffix}"),
            args,
            stdin: Vec::new(),
            files: vec![(name.to_string(), contents.clone())],
            fixtures: false,
        });
    }
    runs
}

#[test]
fn every_certificate_fixture_prints_alike() {
    let mut runs = Vec::new();
    for (label, path) in certificate_files() {
        let name = if path.extension() == Some(OsStr::new("der")) {
            "cert.der"
        } else {
            "cert.pem"
        };
        runs.extend(printing_runs(
            &label,
            name,
            fs::read(&path).unwrap_or_default(),
        ));
    }
    for (index, der) in limbo_certificates().into_iter().enumerate() {
        if index % LIMBO_STRIDE == 0 {
            runs.extend(printing_runs(&format!("limbo/{index}"), "cert.der", der));
        }
    }
    compare(
        "certificate fixtures, -text and every printing option",
        &runs,
    );
}

#[test]
#[ignore = "30,343 certificates, two runs each per binary: about ten minutes"]
fn every_limbo_certificate_prints_alike() {
    let runs: Vec<Run> = limbo_certificates()
        .into_iter()
        .enumerate()
        .flat_map(|(index, der)| printing_runs(&format!("limbo/{index}"), "cert.der", der))
        .collect();
    compare("x509-limbo, -text and every printing option", &runs);
}

/// One DER element.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match u8::try_from(body.len()) {
        Ok(short) if short < 0x80 => out.push(short),
        Ok(long) => out.extend([0x81, long]),
        Err(_) => {
            let [high, low] = u16::try_from(body.len()).unwrap_or(0).to_be_bytes();
            out.extend([0x82, high, low]);
        }
    }
    out.extend_from_slice(body);
    out
}

fn other_name(oid: &[u8], value: &[u8]) -> Vec<u8> {
    tlv(0xa0, &[&tlv(0x06, oid)[..], &tlv(0xa0, value)].concat())
}

const UPN: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03];
const SMTP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09];
const XMPP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x05];
const SRV: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x07];
const NAI: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x08];
const PERMANENT: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x03];
const HARDWARE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x04];
const UNKNOWN: &[u8] = &[0x2a, 0x03, 0x04];

/// GeneralNames of every form, valid and not, by label. The EdiPartyNames
/// the oracle cannot decode are labeled `edi-refused-`.
fn general_names() -> Vec<(String, Vec<u8>)> {
    let party = |string: Vec<u8>| tlv(0xa5, &tlv(0xa1, &string));
    let name = |rdns: &[(&[u8], u8, &[u8])]| {
        let mut sequence = Vec::new();
        for (oid, tag, value) in rdns {
            sequence.extend(tlv(
                0x31,
                &tlv(0x30, &[tlv(0x06, oid), tlv(*tag, value)].concat()),
            ));
        }
        tlv(0xa4, &tlv(0x30, &sequence))
    };
    let mut names: Vec<(&str, Vec<u8>)> = vec![
        ("email", tlv(0x81, b"a@b")),
        ("email-nul", tlv(0x81, b"a\0b")),
        ("email-control", tlv(0x81, b"a\nb\rc\td\x7fe\x1ff~")),
        ("dns", tlv(0x82, b"d.example")),
        ("dns-nul", tlv(0x82, b"d\0x")),
        ("dns-high", tlv(0x82, b"\xe9x")),
        ("uri", tlv(0x86, b"http://x/")),
        ("uri-nul", tlv(0x86, b"u\0x")),
        ("x400", tlv(0xa3, &tlv(0x30, b""))),
        ("ip4", tlv(0x87, &[192, 0, 2, 1])),
        (
            "ip6",
            tlv(
                0x87,
                &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
        ),
        ("ip-odd", tlv(0x87, &[1, 2, 3])),
        ("ip-empty", tlv(0x87, b"")),
        ("ip-mask", tlv(0x87, &[10, 0, 0, 0, 255, 0, 0, 0])),
        ("rid", tlv(0x88, &[0x2a, 0x03, 0x04])),
        ("dir-empty", tlv(0xa4, &tlv(0x30, b""))),
        (
            "dir",
            name(&[
                (&[0x55, 0x04, 0x03], 0x0c, b"A, \"q\""),
                (&[0x55, 0x04, 0x0a], 0x13, b"B"),
            ]),
        ),
        (
            "dir-multi",
            tlv(
                0xa4,
                &tlv(
                    0x30,
                    &tlv(
                        0x31,
                        &[
                            tlv(
                                0x30,
                                &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"A")].concat(),
                            ),
                            tlv(
                                0x30,
                                &[tlv(0x06, &[0x55, 0x04, 0x0a]), tlv(0x0c, b"B")].concat(),
                            ),
                        ]
                        .concat(),
                    ),
                ),
            ),
        ),
        ("othername-upn", other_name(UPN, &tlv(0x0c, b"u@x"))),
        (
            "othername-upn-nul",
            other_name(UPN, &tlv(0x0c, b"u\xe9\0\nx")),
        ),
        ("othername-upn-high", other_name(UPN, &tlv(0x0c, b"u\xe9x"))),
        ("othername-upn-empty", other_name(UPN, &tlv(0x0c, b""))),
        ("othername-upn-ia5", other_name(UPN, &tlv(0x16, b"u@x"))),
        ("othername-smtp", other_name(SMTP, &tlv(0x0c, b"s@x"))),
        ("othername-xmpp", other_name(XMPP, &tlv(0x0c, b"j@x"))),
        ("othername-srv", other_name(SRV, &tlv(0x16, b"_s.x"))),
        (
            "othername-srv-nul",
            other_name(SRV, &tlv(0x16, b"_s\xe9\0x")),
        ),
        ("othername-srv-utf8", other_name(SRV, &tlv(0x0c, b"_s.x"))),
        ("othername-nai", other_name(NAI, &tlv(0x0c, b"r"))),
        (
            "othername-permanent",
            other_name(
                PERMANENT,
                &tlv(0x30, &[tlv(0x0c, b"id"), tlv(0x06, &[0x2a, 0x03])].concat()),
            ),
        ),
        (
            "othername-permanent-empty",
            other_name(PERMANENT, &tlv(0x30, b"")),
        ),
        (
            "othername-hardware",
            other_name(
                HARDWARE,
                &tlv(
                    0x30,
                    &[tlv(0x06, &[0x2a, 0x03]), tlv(0x04, &[1, 2])].concat(),
                ),
            ),
        ),
        ("othername-unknown", other_name(UNKNOWN, &tlv(0x0c, b"v"))),
        (
            "othername-unknown-nul",
            other_name(UNKNOWN, &tlv(0x0c, b"v\0w")),
        ),
        (
            "othername-unknown-high",
            other_name(UNKNOWN, &tlv(0x0c, b"v\xe9w")),
        ),
        (
            "othername-unknown-int",
            other_name(UNKNOWN, &tlv(0x02, &[5])),
        ),
        ("edi", party(tlv(0x0c, b"x"))),
        (
            "edi-assigner",
            tlv(
                0xa5,
                &[tlv(0xa0, &tlv(0x0c, b"n")), tlv(0xa1, &tlv(0x0c, b"x"))].concat(),
            ),
        ),
        ("edi-teletex", party(tlv(0x14, b"x"))),
        ("edi-printable", party(tlv(0x13, b"x"))),
        ("edi-universal", party(tlv(0x1c, b"\0\0\0x"))),
        ("edi-bmp", party(tlv(0x1e, b"\0x"))),
        ("edi-utf8-invalid", party(tlv(0x0c, b"\xff"))),
        ("edi-constructed", party(tlv(0x2c, &tlv(0x0c, b"x")))),
        ("edi-constructed-octets", party(tlv(0x2c, &tlv(0x04, b"x")))),
        ("edi-constructed-empty", party(tlv(0x2c, b""))),
        (
            "edi-constructed-split",
            party(tlv(0x3e, &[tlv(0x1e, b"x"), tlv(0x1e, b"y")].concat())),
        ),
        ("edi-refused-ia5", party(tlv(0x16, b"x"))),
        ("edi-refused-context-class", party(tlv(0x8c, b"x"))),
        ("edi-refused-none", tlv(0xa5, b"")),
        (
            "edi-refused-assigner-only",
            tlv(0xa5, &tlv(0xa0, &tlv(0x0c, b"n"))),
        ),
        (
            "edi-refused-trailing",
            tlv(
                0xa5,
                &[tlv(0xa1, &tlv(0x0c, b"x")), tlv(0x05, b"")].concat(),
            ),
        ),
        (
            "edi-refused-inner-trailing",
            tlv(
                0xa5,
                &tlv(0xa1, &[tlv(0x0c, b"x"), tlv(0x05, b"")].concat()),
            ),
        ),
        (
            "edi-refused-assigner-ia5",
            tlv(
                0xa5,
                &[tlv(0xa0, &tlv(0x16, b"n")), tlv(0xa1, &tlv(0x0c, b"x"))].concat(),
            ),
        ),
        ("edi-refused-bmp-odd", party(tlv(0x1e, b"x"))),
        ("edi-refused-universal-odd", party(tlv(0x1c, b"\0\0x"))),
        ("edi-refused-primitive-party", tlv(0xa5, &tlv(0x81, b"x"))),
        (
            "edi-refused-constructed-bmp-odd",
            party(tlv(0x3e, &tlv(0x1e, b"x"))),
        ),
        (
            "edi-refused-constructed-ia5",
            party(tlv(0x36, &tlv(0x16, b"x"))),
        ),
    ];
    let mut nested = tlv(0x0c, b"x");
    let mut deep = Vec::new();
    for layers in 1..=7 {
        nested = tlv(0x2c, &nested);
        deep.push((layers, party(nested.clone())));
    }
    let mut out: Vec<(String, Vec<u8>)> = names
        .drain(..)
        .map(|(label, der)| (label.to_string(), der))
        .collect();
    for (layers, der) in deep.into_iter().skip(4) {
        let label = if layers <= 6 {
            format!("edi-constructed-{layers}-layers")
        } else {
            format!("edi-refused-constructed-{layers}-layers")
        };
        out.push((label, der));
    }
    out
}

/// The printers a GeneralName goes through: its extension, and the
/// extension's value around one name.
const PRINTERS: &[(&str, &str)] = &[
    ("dp", "crlDistributionPoints"),
    ("issuer", "crlDistributionPoints"),
    ("nc", "nameConstraints"),
    ("san", "subjectAltName"),
    ("aia", "authorityInfoAccess"),
];

fn printer_value(printer: &str, name: &[u8]) -> Vec<u8> {
    match printer {
        "dp" => tlv(0x30, &tlv(0x30, &tlv(0xa0, &tlv(0xa0, name)))),
        "issuer" => tlv(
            0x30,
            &tlv(
                0x30,
                &[
                    tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://x"))),
                    tlv(0xa2, name),
                ]
                .concat(),
            ),
        ),
        "nc" => tlv(0x30, &tlv(0xa0, &tlv(0x30, name))),
        "san" => tlv(0x30, name),
        _ => tlv(
            0x30,
            &tlv(
                0x30,
                &[
                    &tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02])[..],
                    name,
                ]
                .concat(),
            ),
        ),
    }
}

#[test]
fn general_names_of_every_form_print_alike() {
    let Some(maker) = oracles().into_iter().find(|oracle| oracle.at_least(4, 1)) else {
        eprintln!("SKIP general names: no 4.1 oracle to sign them (set OXI_SSL_ORACLES)");
        return;
    };
    let key = corpus().join("files/keys/ED25519.pem");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli_x509_names");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let names = general_names();
    let mut jobs = Vec::new();
    for (printer, extension) in PRINTERS {
        for (label, der) in &names {
            let hex: String = printer_value(printer, der)
                .iter()
                .map(|octet| format!("{octet:02x}"))
                .collect();
            jobs.push((
                format!("{printer}/{label}"),
                *extension,
                format!("[e]\n{extension} = DER:{hex}\n"),
            ));
        }
    }
    let certificates = parallel(jobs.len(), |job| {
        let (label, _, section) = &jobs[job];
        let stem = dir.join(label.replace('/', "-"));
        let config = stem.with_extension("cnf");
        let certificate = stem.with_extension("der");
        fs::write(&config, section).unwrap_or_else(|err| panic!("{}: {err}", config.display()));
        let status = Command::new(&maker.path)
            .args([
                "x509", "-new", "-subj", "/CN=t", "-days", "1", "-outform", "DER", "-key",
            ])
            .arg(&key)
            .arg("-extfile")
            .arg(&config)
            .args(["-extensions", "e", "-out"])
            .arg(&certificate)
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status_in_time();
        assert!(
            status.is_ok_and(|status| status.success()),
            "{label}: the oracle did not sign it"
        );
        fs::read(&certificate).unwrap_or_default()
    });
    let mut runs = Vec::new();
    for ((label, extension, _), certificate) in jobs.iter().zip(certificates) {
        for (option, args) in [
            ("text", vec!["-text"]),
            ("purpose", vec!["-purpose"]),
            ("ext", vec!["-ext", extension]),
        ] {
            let mut all: Vec<String> = ["-in", "cert.der", "-inform", "DER", "-noout"]
                .iter()
                .map(|arg| (*arg).to_string())
                .collect();
            all.extend(args.iter().map(|arg| (*arg).to_string()));
            runs.push(Run {
                label: format!("general-name#{option}/{label}"),
                args: all,
                stdin: Vec::new(),
                files: vec![("cert.der".into(), certificate.clone())],
                fixtures: false,
            });
        }
    }
    compare("general names of every form in every printer", &runs);
}

/// Extension sections for the signing runs, one per kind.
const SECTIONS: &str = r#"
[basic]
basicConstraints = critical, CA:TRUE, pathlen:2
keyUsage = critical, digitalSignature, keyEncipherment, keyAgreement, keyCertSign, cRLSign
extendedKeyUsage = serverAuth, clientAuth, codeSigning, emailProtection, timeStamping, OCSPSigning, 1.2.3.4
[ids]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer:always
[names]
subjectAltName = DNS:a.example, IP:192.0.2.7, IP:2001:db8::7, email:copy, email:n@x.example, URI:https://x.example/, RID:1.2.3.4, dirName:dn, otherName:1.3.6.1.5.5.7.8.9;UTF8:m@x.example
issuerAltName = issuer:copy, DNS:issuer.example
[access]
authorityInfoAccess = OCSP;URI:http://ocsp.example/, caIssuers;URI:http://ca.example/ca.der
subjectInfoAccess = caRepository;URI:http://repo.example/
crlDistributionPoints = URI:http://crl.example/a.crl, dp
freshestCRL = URI:http://crl.example/delta.crl
[policies]
certificatePolicies = ia5org, 2.5.29.32.0, @policy
policyConstraints = requireExplicitPolicy:0, inhibitPolicyMapping:1
inhibitAnyPolicy = 1
policyMappings = 1.2.3.4.5:1.2.3.4.6
[constraints]
nameConstraints = permitted;DNS:.example, permitted;IP:192.0.2.0/255.255.255.0, permitted;IP:2001:db8::/ffff:ffff::, excluded;email:bad.example, permitted;dirName:dn
[netscape]
nsComment = "a comment, with a comma"
nsCertType = client, server, email, objsign, sslCA, emailCA, objCA
nsBaseUrl = http://ns.example/
tlsfeature = status_request, status_request_v2
noCheck = ignored
[raw]
1.2.3.4.1 = critical, DER:05:00
1.2.3.4.2 = ASN1:SEQUENCE:seq
1.2.3.4.3 = ASN1:EXP:3,UTF8:explicit
1.2.3.4.4 = ASN1:FORMAT:BITLIST,BITSTR:1,5,9
[seq]
a = INT:-129
b = OID:commonName
c = BOOL:yes
d = UTC:260101000000Z
e = FORMAT:HEX,OCT:00ff
f = IA5:ia5
[dn]
C = US
O = oxi-ssl
1.CN = first
2.CN = second
+OU = joined
[dp]
fullname = URI:http://crl.example/b.crl
reasons = keyCompromise, CACompromise, AACompromise
CRLissuer = DNS:crl.example
[policy]
policyIdentifier = 1.2.3.4.5
CPS.1 = https://cps.example/
userNotice.1 = @notice
[notice]
explicitText = "UTF8:explicit"
organization = oxi-ssl
noticeNumbers = 1, 2, 3
"#;

#[test]
fn requests_of_every_family_are_signed_alike() {
    let csr = vectors_dir().join("oracle/4.1.1/x509-csr");
    let key = fs::read(corpus().join("files/keys/ED25519.pem")).unwrap_or_default();
    let ca = fs::read(corpus().join("files/x509/ca.pem")).unwrap_or_default();
    let sections: Vec<&str> = SECTIONS
        .lines()
        .filter_map(|line| line.strip_prefix('[')?.strip_suffix(']'))
        .filter(|name| !["seq", "dn", "dp", "policy", "notice"].contains(name))
        .collect();
    let mut runs = Vec::new();
    let mut families: Vec<PathBuf> = fs::read_dir(&csr)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    families.sort();
    for family in families {
        let name = family
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        for request in ["plain.csr.pem", "ext.csr.pem"] {
            let contents = fs::read(family.join(request)).unwrap_or_default();
            if contents.is_empty() {
                continue;
            }
            let mut variants: Vec<(String, Vec<&str>)> = sections
                .iter()
                .map(|section| {
                    (
                        (*section).to_string(),
                        vec!["-extfile", "e.cnf", "-extensions", section],
                    )
                })
                .collect();
            variants.push((
                "copy".into(),
                vec![
                    "-copy_extensions",
                    "copy",
                    "-extfile",
                    "e.cnf",
                    "-extensions",
                    "ids",
                ],
            ));
            for (variant, options) in variants {
                let mut args: Vec<String> = [
                    "-req",
                    "-in",
                    "r.csr",
                    "-CA",
                    "ca.pem",
                    "-CAkey",
                    "ca.key",
                    "-set_serial",
                    "0x0102030405060708090a0b0c0d0e0f1011121314",
                    "-not_before",
                    "20260101000000Z",
                    "-not_after",
                    "20360101000000Z",
                    "-outform",
                    "DER",
                    "-out",
                    "c.der",
                ]
                .iter()
                .map(|arg| (*arg).to_string())
                .collect();
                args.extend(options.iter().map(|option| (*option).to_string()));
                runs.push(Run {
                    label: format!("x509-csr/{name}/{request}#{variant}"),
                    args,
                    stdin: Vec::new(),
                    files: vec![
                        ("r.csr".into(), contents.clone()),
                        ("ca.pem".into(), ca.clone()),
                        ("ca.key".into(), key.clone()),
                        ("e.cnf".into(), SECTIONS.as_bytes().to_vec()),
                    ],
                    fixtures: false,
                });
            }
        }
    }
    compare("requests signed with each extension section", &runs);
}
