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
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Instant;

use oxi_ssl::rand::{Rng, SystemRng};
use oxi_ssl_conformance::residue::depth::{self, Depth, PAINT_WORDS};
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

/// A child started with `args` and sent `input`, which has said it is
/// ready: it blocks until its stdin closes.
struct Ready {
    child: Child,
    stdin: ChildStdin,
    reported: Vec<(String, Vec<u8>)>,
}

impl Ready {
    /// Starts `residue-child` with `args`, sends it `input`, and waits for
    /// it to print `ready`, collecting the values it reports before.
    fn start(args: &[&str], input: &[u8]) -> Self {
        let name = args.join(" ");
        // glibc's thread cache writes two words over the front of a block
        // freed into it, and a fast bin one: without the cache a freed
        // 16-byte secret keeps a window the search can find.
        let mut child = Command::new(env!("CARGO_BIN_EXE_residue-child"))
            .args(args)
            .env("GLIBC_TUNABLES", "glibc.malloc.tcache_count=0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("the child starts");
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(input).expect("the input is sent");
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
                    panic!("{name}: the child was not ready within {DEADLINE:?}");
                }
                Err(RecvTimeoutError::Disconnected) => {
                    drop(stdin);
                    let status = child.wait_in_time().expect("the child ends");
                    panic!("{name}: the child ended before it was ready: {status}");
                }
            }
        }
        Self {
            child,
            stdin,
            reported,
        }
    }

    /// Closes the child's stdin and checks it exits cleanly.
    fn finish(mut self, name: &str) {
        drop(self.stdin);
        let status = self.child.wait_in_time().expect("the child ends");
        assert!(status.success(), "{name}: the child failed: {status}");
    }
}

/// Runs `case` in a child on fresh random input and reads its memory, or
/// says why the memory cannot be read.
fn scan(case: &Case) -> Result<Scan, String> {
    let mut input = vec![0u8; case.input_len];
    SystemRng.fill_bytes(&mut input).expect("random input");
    let ready = Ready::start(&[case.name], &input);
    let result = read_memory(ready.child.id(), case, &input, &ready.reported);
    ready.finish(case.name);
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

/// How far below the bottom of a stack wipe's zeros the deepest word an
/// operation wrote may lie: a callee of the wipe's own, such as a zeroing
/// loop out of line, may leave its return address and saved registers
/// there, and they hold no secret.
const TOLERANCE: usize = 64;

/// The painted region of a child's stack after an operation ran in it:
/// each word from the paint's deepest up, None where the paint is intact.
struct Painted(Vec<Option<u64>>);

/// Where a stack wipe's zeros lie, in bytes below the paint's top.
#[derive(Debug, Clone, Copy)]
struct Band {
    top: usize,
    bottom: usize,
}

impl Painted {
    /// The bytes below the paint's top of the deepest word written.
    fn depth(&self) -> usize {
        self.0
            .iter()
            .position(Option::is_some)
            .map_or(0, |index| (PAINT_WORDS - index) * 8)
    }

    /// The nearest run of at least `min` zero words above the deepest
    /// word written, which a stack wipe leaves. One word written between
    /// zeros does not end the run: a wipe that runs later and deeper leaves
    /// its return address over the dead zeros of an earlier one.
    fn band(&self, min: usize) -> Option<Band> {
        let deepest = self.0.iter().position(Option::is_some)?;
        let zero = |index: usize| index < PAINT_WORDS && self.0[index] == Some(0);
        let bridge = |index: usize| self.0[index].is_some() && zero(index - 1) && zero(index + 1);
        let mut index = deepest;
        while index < PAINT_WORDS {
            if !zero(index) {
                index += 1;
                continue;
            }
            let start = index;
            let mut zeros = 0;
            while index < PAINT_WORDS && (zero(index) || bridge(index)) {
                zeros += usize::from(zero(index));
                index += 1;
            }
            if zeros >= min {
                return Some(Band {
                    top: (PAINT_WORDS - index) * 8,
                    bottom: (PAINT_WORDS - start) * 8,
                });
            }
        }
        None
    }

    /// The bytes the operation wrote below the zeros of its stack wipe of
    /// `words` words: from the deepest word written to the bottom of the
    /// nearest run above it of at least half the wipe's zeros (the frames
    /// that run after the wipe may write over its top), or the whole depth
    /// when no such run lies above it.
    fn below_wipe(&self, words: usize) -> usize {
        self.band(words.div_ceil(2))
            .map_or(self.depth(), |band| self.depth() - band.bottom)
    }
}

/// Runs depth case `name` in a child and reads its painted stack, or says
/// why the memory cannot be read.
fn painted(name: &str) -> Result<Painted, String> {
    let ready = Ready::start(&["--depth", name], &[]);
    let result = read_paint(ready.child.id());
    ready.finish(name);
    result
}

fn read_paint(pid: u32) -> Result<Painted, String> {
    let mem = match File::open(format!("/proc/{pid}/mem")) {
        Ok(mem) => mem,
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            return Err(format!("cannot read process {pid}'s memory: {error}"));
        }
        Err(error) => panic!("/proc/{pid}/mem: {error}"),
    };
    let stack = regions(pid)
        .into_iter()
        .find(|r| r.name == "[stack]")
        .expect("a stack among the regions");
    let len = usize::try_from(stack.end - stack.start).expect("the stack fits in memory");
    let mut memory = vec![0u8; len];
    match mem.read_exact_at(&mut memory, stack.start) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            return Err(format!("cannot read process {pid}'s memory: {error}"));
        }
        Err(error) => panic!("reading the stack at {:#x}: {error}", stack.start),
    }
    let words: Vec<u64> = memory
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect();
    // Each word of intact paint says where the paint's deepest word lies;
    // the place most of them agree on is it.
    let mut starts: HashMap<usize, usize> = HashMap::new();
    for (at, word) in words.iter().enumerate() {
        if let Some(start) = depth::paint_index(*word).and_then(|index| at.checked_sub(index)) {
            *starts.entry(start).or_default() += 1;
        }
    }
    let (&start, &agreeing) = starts
        .iter()
        .max_by_key(|(_, count)| **count)
        .expect("paint on the stack");
    assert!(
        agreeing > PAINT_WORDS / 2,
        "the paint is mostly gone: {agreeing} words"
    );
    Ok(Painted(
        (0..PAINT_WORDS)
            .map(|index| {
                let word = words[start + index];
                (word != depth::paint_word(index)).then_some(word)
            })
            .collect(),
    ))
}

#[test]
fn stack_depth_finds_planted_depths() {
    let mut found = HashMap::new();
    for case in depth::cases().into_iter().filter(|c| c.family == "planted") {
        let painted = match painted(&case.name) {
            Ok(painted) => painted,
            Err(reason) => {
                eprintln!("SKIP stack depth planted: {reason}");
                return;
            }
        };
        println!(
            "stack depth: {}: {} bytes deep, {} below its wipe",
            case.name,
            painted.depth(),
            painted.below_wipe(case.words)
        );
        found.insert(case.name, painted);
    }
    let shallow = found["planted 4 KiB"].depth();
    let deep = found["planted 64 KiB"].depth();
    assert!(
        (4096..4096 + 256).contains(&shallow),
        "a 4 KiB frame measured {shallow} bytes"
    );
    assert_eq!(deep - shallow, 60 * 1024, "the 60 KiB between the two");
    let covered = &found["planted 64 KiB under a 72 KiB wipe"];
    assert!(
        covered.below_wipe(9216) <= TOLERANCE,
        "a wipe deeper than the frame covers it"
    );
    let split = &found["planted 64 KiB under a 72 KiB wipe a later wipe splits"];
    assert!(
        split.below_wipe(9216) <= TOLERANCE,
        "a later wipe's return address over the zeros leaves the wipe whole"
    );
    let short = found["planted 64 KiB under a 32 KiB wipe"].below_wipe(4096);
    assert!(
        (32 * 1024..32 * 1024 + 256).contains(&short),
        "a 32 KiB wipe under a 64 KiB frame leaves {short} bytes below it"
    );
}

/// Measures every depth case of `family` and fails, naming each, if any
/// wrote more than [`TOLERANCE`] bytes below the zeros of its stack wipe.
fn wipes_cover(family: &str) {
    let cases: Vec<Depth> = depth::cases()
        .into_iter()
        .filter(|c| c.family == family)
        .collect();
    assert!(!cases.is_empty(), "no depth case of {family}");
    let mut failures = Vec::new();
    for case in &cases {
        let painted = match painted(&case.name) {
            Ok(painted) => painted,
            Err(reason) => {
                eprintln!("SKIP stack depth {family}: {reason}");
                return;
            }
        };
        let below = painted.below_wipe(case.words);
        println!(
            "stack depth: {}: {} bytes deep, {below} below its {}-byte wipe",
            case.name,
            painted.depth(),
            case.words * 8
        );
        if below > TOLERANCE {
            failures.push(format!(
                "{}: {below} bytes below its {}-byte wipe",
                case.name,
                case.words * 8
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "operations deeper than their stack wipe:\n{}",
        failures.join("\n")
    );
}

#[test]
fn stack_wipes_cover_rsa() {
    wipes_cover("RSA");
}

#[test]
fn stack_wipes_cover_finite_field_dh() {
    wipes_cover("FFDH");
}

#[test]
fn stack_wipes_cover_nist_curves() {
    wipes_cover("NIST curves");
}

#[test]
fn stack_wipes_cover_x25519_x448_ed25519_ed448() {
    wipes_cover("X25519, X448, Ed25519, Ed448");
}

#[test]
fn stack_wipes_cover_ml_dsa() {
    wipes_cover("ML-DSA");
}

#[test]
fn stack_wipes_cover_slh_dsa() {
    wipes_cover("SLH-DSA");
}

#[test]
fn stack_wipes_cover_hashes() {
    wipes_cover("hashes");
}

#[test]
fn stack_wipes_cover_ciphers() {
    wipes_cover("ciphers");
}

#[test]
fn stack_wipes_cover_pkcs12_and_tls() {
    wipes_cover("formats");
}

/// Prints, for every depth case, one tab-separated line: the case, its
/// wipe in bytes, the depth of the deepest word written, and the top and
/// bottom of the wipe's zeros, each in bytes below the paint's top (`-`
/// for none). Run on a tree whose wipes are emptied, it gives each
/// operation's own depth; docs/research/residue.md records both.
#[test]
#[ignore = "prints the measurements docs/research/residue.md records"]
fn stack_depths() {
    for case in depth::cases() {
        let painted = match painted(&case.name) {
            Ok(painted) => painted,
            Err(reason) => {
                eprintln!("SKIP stack depth: {reason}");
                return;
            }
        };
        let band = painted.band(case.words.div_ceil(2).max(1));
        let (top, bottom) = band.map_or(("-".to_string(), "-".to_string()), |band| {
            (band.top.to_string(), band.bottom.to_string())
        });
        println!(
            "stack depth\t{}\t{}\t{}\t{top}\t{bottom}",
            case.name,
            case.words * 8,
            painted.depth()
        );
    }
}
