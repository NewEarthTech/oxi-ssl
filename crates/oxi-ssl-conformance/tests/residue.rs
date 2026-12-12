//! Secrets left in memory after an operation returns and its values drop,
//! read from outside the process with safe code.
//!
//! Each case of `oxi_ssl_conformance::residue` runs in a child process, the
//! `residue-child` binary, on random input from this test. The child drops
//! everything the operation made, says it is ready, and blocks reading its
//! stdin. This test, its parent, then reads `/proc/<pid>/maps` and every
//! writable region of `/proc/<pid>/mem` (the heap, the stack below the
//! child's live frames, and anonymous mappings) and looks for every 8-byte
//! window of every secret the case names: as stored, byte-reversed (a
//! little-endian integer), and loaded into a hash's big-endian 32-bit or
//! 64-bit words. The cases name the forms the library computes in as well,
//! such as field limbs and Montgomery forms. A window of fewer than five
//! distinct byte values is too likely to occur by chance and is skipped.
//!
//! Reading another process's memory needs ptrace access to it. With
//! Yama's `ptrace_scope` at 0 or 1 a parent has it over its own child, so
//! the test runs on a stock Linux; where it is refused, every test here
//! says SKIP on stderr and passes. Other systems have no `/proc/<pid>/mem`.
//!
//! `the_harness_finds_planted_residue` proves the harness sees what it
//! looks for: a copy the child keeps alive, copies it frees unwiped, and a
//! copy left in a dead stack frame are each found where they lie, and the
//! same copies wiped are not. docs/research/residue.md records what each
//! family showed, and which families the search is shown to see into by
//! taking the library's stack wipes out. Run it on a release build too:
//! `cargo test --release -p oxi-ssl-conformance --test residue`.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::FileExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Instant;

use oxi_ssl::rand::{Rng, SystemRng};
use oxi_ssl_conformance::residue::{CASES, Case, Secret};
use oxi_ssl_conformance::{ChildDeadline, DEADLINE, hex};

const WINDOW: usize = 8;

/// The forms a secret of `len` bytes takes in memory, each a list of which
/// of its bytes sits at each position (`None` for a byte not its own): as
/// stored; reversed, a little-endian integer; and loaded into big-endian
/// 32-bit or 64-bit words, as a hash reads its input, at each phase within
/// a word the secret may start at.
fn forms(len: usize) -> Vec<(String, Vec<Option<usize>>)> {
    let mut forms = vec![
        ("as stored".to_string(), (0..len).map(Some).collect()),
        ("reversed".to_string(), (0..len).rev().map(Some).collect()),
    ];
    for width in [4, 8] {
        for phase in 0..width {
            let mut padded: Vec<Option<usize>> = vec![None; phase];
            padded.extend((0..len).map(Some));
            padded.resize(padded.len().next_multiple_of(width), None);
            let swapped = padded
                .chunks(width)
                .flat_map(|word| word.iter().rev().copied())
                .collect();
            forms.push((
                format!("in {}-bit words from byte {phase}", width * 8),
                swapped,
            ));
        }
    }
    forms
}

/// One mapping of the child's address space, from `/proc/<pid>/maps`.
struct Region {
    start: u64,
    end: u64,
    name: String,
}

/// A window of a secret found in the child's memory.
struct Hit {
    secret: usize,
    form: usize,
    covers: [usize; WINDOW],
    region: usize,
    address: u64,
}

/// What one run of a case saw.
struct Scan {
    secrets: Vec<Secret>,
    regions: Vec<Region>,
    hits: Vec<Hit>,
    scanned: u64,
}

impl Scan {
    /// Each secret found, with how many of its bytes were found and where:
    /// one line each.
    fn findings(&self) -> Vec<String> {
        let names = forms(0);
        let mut lines = Vec::new();
        for (index, secret) in self.secrets.iter().enumerate() {
            let mut hits: Vec<&Hit> = self.hits.iter().filter(|h| h.secret == index).collect();
            if hits.is_empty() {
                continue;
            }
            let covered: HashSet<usize> = hits.iter().flat_map(|h| h.covers).collect();
            hits.sort_by_key(|h| h.address);
            hits.dedup_by_key(|h| h.address);
            // Windows at consecutive addresses are one copy.
            let mut places: Vec<(usize, u64, usize, usize)> = Vec::new();
            for hit in &hits {
                match places.last_mut() {
                    Some((region, start, len, _))
                        if *region == hit.region
                            && *start + (*len - WINDOW) as u64 + 1 == hit.address =>
                    {
                        *len += 1;
                    }
                    _ => places.push((hit.region, hit.address, WINDOW, hit.form)),
                }
            }
            let mut line = format!(
                "{} ({} bytes): {} of its bytes, in {} place(s):",
                secret.name,
                secret.bytes.len(),
                covered.len(),
                places.len()
            );
            for (region, start, len, form) in places.iter().take(6) {
                let region = &self.regions[*region].name;
                let form = &names[*form].0;
                let _ = write!(line, " {len} B {form} at {start:#x} in {region};");
            }
            if places.len() > 6 {
                let _ = write!(line, " and {} more", places.len() - 6);
            }
            lines.push(line);
        }
        lines
    }

    fn found_in(&self, secret: usize) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .hits
            .iter()
            .filter(|h| h.secret == secret)
            .map(|h| self.regions[h.region].name.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }
}

/// Every 8-byte window of every form of every secret, by its value, with
/// the secret, the form, and the secret's bytes it holds.
struct Needles {
    windows: HashMap<u64, Vec<(usize, usize, [usize; WINDOW])>>,
}

impl Needles {
    fn new(secrets: &[Secret]) -> Self {
        let mut windows: HashMap<u64, Vec<(usize, usize, [usize; WINDOW])>> = HashMap::new();
        for (index, secret) in secrets.iter().enumerate() {
            for (form, (_, positions)) in forms(secret.bytes.len()).iter().enumerate() {
                for window in positions.windows(WINDOW) {
                    let Some(covers) = window
                        .iter()
                        .copied()
                        .collect::<Option<Vec<usize>>>()
                        .and_then(|covers| <[usize; WINDOW]>::try_from(covers).ok())
                    else {
                        continue;
                    };
                    let bytes = covers.map(|i| secret.bytes[i]);
                    let mut distinct = bytes.to_vec();
                    distinct.sort_unstable();
                    distinct.dedup();
                    if distinct.len() < 5 {
                        continue;
                    }
                    windows
                        .entry(u64::from_le_bytes(bytes))
                        .or_default()
                        .push((index, form, covers));
                }
            }
        }
        Self { windows }
    }

    fn search(&self, memory: &[u8], region: usize, start: u64, hits: &mut Vec<Hit>) {
        for (position, window) in memory.windows(WINDOW).enumerate() {
            let key = u64::from_le_bytes(window.try_into().expect("8 bytes"));
            if let Some(found) = self.windows.get(&key) {
                for &(secret, form, covers) in found {
                    hits.push(Hit {
                        secret,
                        form,
                        covers,
                        region,
                        address: start + position as u64,
                    });
                }
            }
        }
    }
}

/// The writable mappings of process `pid`, and the rest by name only.
fn regions(pid: u32) -> Vec<Region> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("the maps read");
    let mut regions = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            panic!("a maps line without a range and permissions: {line}");
        };
        let name = fields.nth(3).unwrap_or("anonymous").to_string();
        if !perms.starts_with("rw") {
            continue;
        }
        let (start, end) = range.split_once('-').expect("a range");
        regions.push(Region {
            start: u64::from_str_radix(start, 16).expect("hex"),
            end: u64::from_str_radix(end, 16).expect("hex"),
            name,
        });
    }
    regions
}

/// Runs `case` in a child on fresh random input and reads its memory, or
/// says why the memory cannot be read.
fn scan(case: &Case) -> Result<Scan, String> {
    let mut input = vec![0u8; case.input_len];
    SystemRng.fill_bytes(&mut input).expect("random input");
    // glibc's thread cache writes two words over the front of a block
    // freed into it, and a fast bin one: without the cache a freed 16-byte
    // secret keeps a window the search can find.
    let mut child = Command::new(env!("CARGO_BIN_EXE_residue-child"))
        .arg(case.name)
        .env("GLIBC_TUNABLES", "glibc.malloc.tcache_count=0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("the child starts");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(&input).expect("the input is sent");
    let stdout = child.stdout.take().expect("stdout");
    let (lines, received) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let started = Instant::now();
    let mut reported = Vec::new();
    loop {
        let left = DEADLINE.saturating_sub(started.elapsed());
        match received.recv_timeout(left) {
            Ok(line) if line == "ready" => break,
            Ok(line) => {
                let rest = line.strip_prefix("secret ").expect("a secret line");
                let (name, value) = rest.rsplit_once(' ').expect("a name and a value");
                reported.push((name.to_string(), hex(value).expect("hex")));
            }
            Err(RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait_in_time();
                panic!("{}: the child was not ready within {DEADLINE:?}", case.name);
            }
            Err(RecvTimeoutError::Disconnected) => {
                drop(stdin);
                let status = child.wait_in_time().expect("the child ends");
                panic!(
                    "{}: the child ended before it was ready: {status}",
                    case.name
                );
            }
        }
    }
    let pid = child.id();
    let result = read_memory(pid, case, &input, &reported);
    drop(stdin);
    let status = child.wait_in_time().expect("the child ends");
    assert!(
        status.success(),
        "{}: the child failed: {status}",
        case.name
    );
    result
}

fn read_memory(
    pid: u32,
    case: &Case,
    input: &[u8],
    reported: &[(String, Vec<u8>)],
) -> Result<Scan, String> {
    let mem = match File::open(format!("/proc/{pid}/mem")) {
        Ok(mem) => mem,
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            return Err(format!("cannot read process {pid}'s memory: {error}"));
        }
        Err(error) => panic!("/proc/{pid}/mem: {error}"),
    };
    let regions = regions(pid);
    let secrets = (case.secrets)(input, reported);
    let needles = Needles::new(&secrets);
    let mut hits = Vec::new();
    let mut scanned = 0;
    for (index, region) in regions.iter().enumerate() {
        let len = usize::try_from(region.end - region.start).expect("a region fits in memory");
        let mut memory = vec![0u8; len];
        match mem.read_exact_at(&mut memory, region.start) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                return Err(format!("cannot read process {pid}'s memory: {error}"));
            }
            Err(error) => panic!(
                "{}: reading {} at {:#x}: {error}",
                case.name, region.name, region.start
            ),
        }
        needles.search(&memory, index, region.start, &mut hits);
        scanned += len as u64;
    }
    assert!(
        regions.iter().any(|r| r.name == "[stack]"),
        "{}: no stack among the regions read",
        case.name
    );
    Ok(Scan {
        secrets,
        regions,
        hits,
        scanned,
    })
}

/// Runs every case whose name starts with `family` and fails, with every
/// finding, if any left a secret behind.
fn clean(family: &str) {
    let cases: Vec<&Case> = CASES
        .iter()
        .filter(|c| c.name.starts_with(family))
        .collect();
    assert!(!cases.is_empty(), "no case of {family}");
    let mut failures = Vec::new();
    for case in cases {
        let scan = match scan(case) {
            Ok(scan) => scan,
            Err(reason) => {
                eprintln!("SKIP residue {family}: {reason}");
                return;
            }
        };
        let findings = scan.findings();
        println!(
            "residue: {}: {} secrets, {} bytes in {} regions: {}",
            case.name,
            scan.secrets.len(),
            scan.scanned,
            scan.regions.len(),
            if findings.is_empty() {
                "none found"
            } else {
                "FOUND"
            }
        );
        if !findings.is_empty() {
            failures.push(format!("{}:\n  {}", case.name, findings.join("\n  ")));
        }
    }
    assert!(
        failures.is_empty(),
        "secrets left behind:\n{}",
        failures.join("\n")
    );
}

/// Where a planted copy must be found.
enum Expected {
    Heap,
    Stack,
    Nowhere,
}

#[test]
fn the_harness_finds_planted_residue() {
    let expected = [
        ("planted live heap", Expected::Heap),
        ("planted freed heap", Expected::Heap),
        ("planted freed small heap", Expected::Heap),
        ("planted dead stack", Expected::Stack),
        ("planted wiped", Expected::Nowhere),
    ];
    for (name, expected) in expected {
        let case = oxi_ssl_conformance::residue::find(name).expect("the case");
        let scan = match scan(case) {
            Ok(scan) => scan,
            Err(reason) => {
                eprintln!("SKIP residue planted: {reason}");
                return;
            }
        };
        let places = scan.found_in(0);
        println!(
            "residue: {name}: found in {places:?}; {:?}",
            scan.findings()
        );
        match expected {
            Expected::Heap => assert!(
                !places.is_empty() && !places.contains(&"[stack]"),
                "{name}: found in {places:?}"
            ),
            Expected::Stack => assert_eq!(places, ["[stack]"], "{name}"),
            Expected::Nowhere => assert!(places.is_empty(), "{name}: found in {places:?}"),
        }
    }
}

#[test]
fn ml_kem() {
    clean("ML-KEM");
}

#[test]
fn ml_dsa() {
    clean("ML-DSA");
}

#[test]
fn slh_dsa() {
    clean("SLH-DSA");
}

#[test]
fn x25519_x448() {
    clean("X");
}

#[test]
fn ed25519_ed448() {
    clean("Ed");
}

#[test]
fn nist_curves() {
    clean("P-");
}

#[test]
fn rsa() {
    clean("RSA");
}

#[test]
fn finite_field_dh() {
    clean("FFDH");
}

#[test]
fn aead() {
    clean("AEAD");
}

#[test]
fn kdf() {
    clean("KDF");
}

#[test]
fn ciphers() {
    clean("Cipher ");
}

#[test]
fn macs() {
    clean("MAC ");
}

#[test]
fn argon2() {
    clean("Argon2");
}

#[test]
fn tls() {
    clean("TLS");
}

#[test]
fn cms() {
    clean("CMS ");
}

#[test]
fn pkcs() {
    clean("PKCS");
}
