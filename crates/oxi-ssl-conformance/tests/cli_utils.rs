//! Differential tests of `asn1parse`, `passwd`, `prime`, and `rehash`
//! against the `openssl` oracles, for what the recorded corpus in
//! rust/app-cases/ cannot hold: random salts and random primes, checked by
//! the other side; symbolic links made before `rehash` runs and a folder
//! nobody may write; and BER built at random from a fixed seed, which both
//! sides must print alike (docs/research/cli-utils.md).
//!
//! The binary is built as in cli_dgst.rs: `CARGO_BIN_EXE_oxi-ssl` exists
//! only for tests of the package that owns it. Every child runs under the
//! conformance crate's deadline.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl::bignum::Uint;
use oxi_ssl_conformance::{CommandDeadline, Oracle};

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
            .status_within(oxi_ssl_conformance::BUILD_DEADLINE)
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

/// The corpus fixtures, which the Unix-only `rehash` tests copy.
#[cfg(unix)]
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust/app-cases/files")
}

/// A folder of its own, removed when dropped.
struct WorkDir(PathBuf);

impl std::ops::Deref for WorkDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = make_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn work_dir(name: &str) -> WorkDir {
    static MADE: AtomicUsize = AtomicUsize::new(0);
    let count = MADE.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_utils")
        .join(format!("{name}-{}-{count}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    WorkDir(dir)
}

/// What a run gave: the exit code, stdout, and stderr without OpenSSL's
/// error-stack lines.
#[derive(Debug, PartialEq, Eq)]
struct Ran {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Runs `binary` in `dir`, stdin closed, under the conformance crate's
/// deadline.
fn run(binary: &Path, dir: &Path, args: &[&str]) -> Ran {
    let output = Command::new(binary)
        .current_dir(dir)
        .args(args)
        .env(
            "OPENSSL_CONF",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    let stderr: Vec<u8> = output
        .stderr
        .split_inclusive(|&b| b == b'\n')
        .filter(|line| !is_stack_line(line))
        .flatten()
        .copied()
        .collect();
    Ran {
        code: output.status.code(),
        stdout: output.stdout,
        stderr,
    }
}

/// An OpenSSL error-stack line: hex digits, then `:error:`.
fn is_stack_line(line: &[u8]) -> bool {
    let hex = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    hex > 0
        && line
            .get(hex..)
            .is_some_and(|rest| rest.starts_with(b":error:"))
}

/// Runs `check` against every oracle, or skips on stderr when there is none.
fn for_each_oracle(test: &str, check: impl Fn(&Oracle) -> usize) {
    let oracles = oxi_ssl_conformance::oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let compared = check(oracle);
        println!("{test}: {}: {compared} comparisons", oracle.version);
        assert!(compared > 0, "{test}: {} compared nothing", oracle.version);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The salt of a hash `passwd` printed, and how long it must be.
fn salt_of(scheme: &str, hash: &str) -> (String, usize) {
    match scheme {
        "-aixmd5" => (hash.split('$').next().unwrap_or_default().into(), 8),
        "-5" | "-6" => (hash.split('$').nth(2).unwrap_or_default().into(), 16),
        _ => (hash.split('$').nth(2).unwrap_or_default().into(), 8),
    }
}

/// A random salt each side draws hashes as the other hashes with it.
#[test]
fn random_salts_hash_as_the_other_side_hashes_them() {
    const ALPHABET: &str = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    for_each_oracle("passwd salts", |oracle| {
        let dir = work_dir("passwd");
        let mut compared = 0;
        for scheme in ["-1", "-apr1", "-aixmd5", "-5", "-6"] {
            for password in ["pw", "", "a much longer password, past one digest's length"] {
                if password.is_empty() && matches!(scheme, "-5" | "-6") {
                    // SHA-crypt refuses an empty password on both sides.
                    let theirs = run(&oracle.path, &dir, &["passwd", scheme, password]);
                    let ours = run(oxi_ssl(), &dir, &["passwd", scheme, password]);
                    assert_eq!((&ours, ours.code), (&theirs, Some(1)), "{}", oracle.version);
                    compared += 1;
                    continue;
                }
                for (drawer, checker) in [
                    (oxi_ssl(), oracle.path.as_path()),
                    (oracle.path.as_path(), oxi_ssl()),
                ] {
                    let drawn = run(drawer, &dir, &["passwd", scheme, password]);
                    assert_eq!(drawn.code, Some(0), "{scheme}: {drawn:?}");
                    let hash = text(&drawn.stdout);
                    let (salt, len) = salt_of(scheme, hash.trim_end());
                    assert_eq!(salt.len(), len, "{scheme}: {hash}");
                    assert!(salt.chars().all(|c| ALPHABET.contains(c)), "{hash}");
                    let again = run(checker, &dir, &["passwd", scheme, "-salt", &salt, password]);
                    assert_eq!(text(&again.stdout), hash, "{}: {scheme}", oracle.version);
                    compared += 1;
                }
            }
        }
        compared
    });
}

/// `(p - 1) / 2` of an odd decimal `p`, in decimal.
fn half(prime: &str) -> String {
    let mut value =
        Uint::from_str_radix_vartime(prime, 10).unwrap_or_else(|err| panic!("{prime}: {err}"));
    value.sub_assign(&Uint::one(1));
    let bytes = value
        .to_be_bytes(8 * value.nlimbs())
        .unwrap_or_else(|err| panic!("{err}"));
    let mut carry = 0;
    let shifted: Vec<u8> = bytes
        .iter()
        .map(|&byte| {
            let out = carry << 7 | byte >> 1;
            carry = byte & 1;
            out
        })
        .collect();
    Uint::from_be_bytes(&shifted).to_decimal_vartime()
}

/// What `prime` says of a decimal number: its upper-case hex, and whether
/// it is prime.
fn verdict(binary: &Path, dir: &Path, number: &str) -> (String, bool) {
    let checked = run(binary, dir, &["prime", number]);
    let line = text(&checked.stdout);
    let hex = line.split(' ').next().unwrap_or_default().to_string();
    (hex, line.ends_with(") is prime\n"))
}

/// Each side's random primes have their size and the top two bits set,
/// and the other side finds them prime, safe ones with `(p - 1) / 2` too.
#[test]
fn generated_primes_pass_the_other_sides_check() {
    for_each_oracle("prime generation", |oracle| {
        let dir = work_dir("prime");
        let mut compared = 0;
        let sizes: &[(&str, bool)] = &[
            ("8", false),
            ("16", false),
            ("33", false),
            ("64", false),
            ("128", false),
            ("512", false),
            ("6", true),
            ("13", true),
            ("64", true),
            ("128", true),
            ("256", true),
        ];
        for &(bits, safe) in sizes {
            for (generator, checker) in [
                (oxi_ssl(), oracle.path.as_path()),
                (oracle.path.as_path(), oxi_ssl()),
            ] {
                let mut args = vec!["prime", "-generate", "-bits", bits];
                if safe {
                    args.push("-safe");
                }
                let made = run(generator, &dir, &args);
                assert_eq!(made.code, Some(0), "{args:?}: {made:?}");
                let prime = text(&made.stdout).trim_end().to_string();
                let (hex, is_prime) = verdict(checker, &dir, &prime);
                assert!(is_prime, "{}: {args:?}: {prime}", oracle.version);
                let width: usize = bits.parse().unwrap_or(0);
                let top = u32::from_str_radix(hex.get(..1).unwrap_or("0"), 16).unwrap_or(0);
                let top_bits = 32 - top.leading_zeros() as usize;
                assert_eq!(4 * (hex.len() - 1) + top_bits, width, "{prime}");
                let two = Uint::from_str_radix_vartime(&prime, 10)
                    .map(|p| bool::from(p.bit(width - 2)))
                    .unwrap_or(false);
                assert!(two, "{prime}: second bit clear");
                if safe {
                    let (_, half_prime) = verdict(checker, &dir, &half(&prime));
                    assert!(half_prime, "{prime}: (p - 1) / 2 is not prime");
                }
                compared += 1;
            }
        }
        compared
    });
}

/// A deterministic generator for the random cases.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

fn length(rng: &mut XorShift, n: usize) -> Vec<u8> {
    let form = rng.below(6);
    if n < 128 && form < 4 {
        return vec![n as u8];
    }
    let mut body: Vec<u8> = n
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|&b| b == 0)
        .collect();
    if body.is_empty() {
        body.push(0);
    }
    if form == 5 {
        body.splice(0..0, std::iter::repeat_n(0, 1 + rng.below(3)));
    }
    let mut out = vec![0x80 | body.len() as u8];
    out.extend(body);
    out
}

fn tag(rng: &mut XorShift, class: u8, constructed: bool, number: u32) -> Vec<u8> {
    let first = class << 6 | if constructed { 0x20 } else { 0 };
    if number < 31 && rng.chance(90) {
        return vec![first | number as u8];
    }
    let mut groups = vec![(number & 0x7f) as u8];
    let mut rest = number >> 7;
    while rest > 0 {
        groups.push(0x80 | (rest & 0x7f) as u8);
        rest >>= 7;
    }
    if rng.chance(10) {
        groups.push(0x80);
    }
    let mut out = vec![first | 0x1f];
    out.extend(groups.iter().rev());
    out
}

fn primitive(rng: &mut XorShift) -> Vec<u8> {
    const NUMBERS: [u32; 21] = [
        1, 2, 3, 4, 5, 6, 10, 12, 19, 22, 23, 24, 30, 28, 7, 9, 0, 17, 16, 33, 13,
    ];
    const SIZES: [usize; 8] = [0, 1, 1, 2, 3, 5, 17, 40];
    let number = NUMBERS[rng.below(NUMBERS.len())];
    let class = if rng.chance(85) {
        0
    } else {
        1 + rng.below(3) as u8
    };
    let size = SIZES[rng.below(SIZES.len())];
    let alphabet: &[u8] = match rng.below(4) {
        0 => b"abcXYZ \n\t",
        1 => b"\x00\xff\x80\x7f",
        2 => b"0123456789",
        _ => &[],
    };
    let body: Vec<u8> = (0..size)
        .map(|_| match alphabet {
            [] => rng.next() as u8,
            some => some[rng.below(some.len())],
        })
        .collect();
    let mut out = tag(rng, class, false, number);
    out.extend(length(rng, body.len()));
    out.extend(body);
    out
}

fn tree(rng: &mut XorShift, depth: usize) -> Vec<u8> {
    const NUMBERS: [u32; 8] = [16, 17, 16, 4, 3, 12, 0, 8];
    if depth > 4 || rng.chance(40) {
        return primitive(rng);
    }
    let kids: Vec<u8> = (0..rng.below(4))
        .flat_map(|_| tree(rng, depth + 1))
        .collect();
    let number = NUMBERS[rng.below(NUMBERS.len())];
    let class = if rng.chance(80) {
        0
    } else {
        1 + rng.below(3) as u8
    };
    let mut out = tag(rng, class, true, number);
    if rng.chance(30) {
        out.push(0x80);
        out.extend(kids);
        if rng.chance(90) {
            out.extend([0, 0]);
        }
    } else {
        out.extend(length(rng, kids.len()));
        out.extend(kids);
    }
    out
}

/// BER built at random, sometimes with a byte changed, prints alike on
/// both sides under random options, `-strparse`, `-offset`, `-length`,
/// and `-out` among them.
#[test]
fn random_ber_prints_as_the_oracle_prints_it() {
    for_each_oracle("asn1parse random BER", |oracle| {
        let dir = work_dir("asn1parse");
        let mut rng = XorShift(0x0123_4567_89ab_cdef);
        let mut compared = 0;
        for _ in 0..400 {
            let mut data: Vec<u8> = (0..1 + rng.below(2))
                .flat_map(|_| tree(&mut rng, 0))
                .collect();
            if rng.chance(20) {
                let at = rng.below(data.len());
                data[at] = rng.next() as u8;
            }
            let mut args: Vec<String> = ["asn1parse", "-inform", "DER", "-in", "in.der"]
                .map(String::from)
                .to_vec();
            if rng.chance(50) {
                args.push("-i".into());
            }
            match rng.below(100) {
                0..30 => args.push("-dump".into()),
                30..45 => args.extend(["-dlimit".into(), (1 + rng.below(19)).to_string()]),
                _ => {}
            }
            for (option, percent) in [("-strparse", 25), ("-offset", 15), ("-length", 15)] {
                if rng.chance(percent) {
                    args.extend([option.into(), (1 + rng.below(data.len() + 1)).to_string()]);
                }
            }
            if rng.chance(10) {
                args.extend(["-out".into(), "out.der".into()]);
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            fs::write(dir.join("in.der"), &data).unwrap_or_else(|err| panic!("{err}"));
            let theirs = run(&oracle.path, &dir, &args);
            let their_out = fs::read(dir.join("out.der")).ok();
            let _ = fs::remove_file(dir.join("out.der"));
            let ours = run(oxi_ssl(), &dir, &args);
            let our_out = fs::read(dir.join("out.der")).ok();
            let _ = fs::remove_file(dir.join("out.der"));
            assert_eq!(
                (ours, our_out),
                (theirs, their_out),
                "{}: {args:?} on {}",
                oracle.version,
                oxi_ssl_conformance::to_hex(&data)
            );
            compared += 1;
        }
        compared
    });
}

#[cfg(unix)]
fn make_writable(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(dir)?.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            make_writable(&entry.path())?;
        }
    }
    Ok(())
}

/// The names in `dir`, each symbolic link with what it points to.
#[cfg(unix)]
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    match fs::read_link(entry.path()) {
                        Ok(target) => format!("{name} -> {}", target.display()),
                        Err(_) => name,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// One `rehash` scenario: the files copied from the fixtures under their
/// new names, the symbolic links made first, and the options.
#[cfg(unix)]
struct Scenario {
    files: &'static [(&'static str, &'static str)],
    links: &'static [(&'static str, &'static str)],
    options: &'static [&'static str],
}

#[cfg(unix)]
const SCENARIOS: &[Scenario] = &[
    Scenario {
        files: &[
            ("root.pem", "verify/root.pem"),
            ("int.pem", "verify/int.pem"),
            ("a.crl.pem", "verify/crl/delta/base-and-delta/a.crl.pem"),
        ],
        links: &[
            ("c974488b.0", "root.pem"),
            ("e651a7fd.r0", "a.crl.pem"),
            ("e999ac23.0", "int.pem"),
            ("c974488b.5", "int.pem"),
            ("12345678.0", "nothing"),
            ("abcdef01.r3", "root.pem"),
            ("abcdef01.10", "root.pem"),
            ("abcdef0.0", "root.pem"),
            ("abcdef012.0", "root.pem"),
            ("abcdef01.x", "root.pem"),
        ],
        options: &["-v"],
    },
    Scenario {
        files: &[
            ("root.pem", "verify/root.pem"),
            ("int.pem", "verify/int.pem"),
        ],
        links: &[("c974488b.5", "int.pem"), ("12345678.0", "nothing")],
        options: &["-n", "-v"],
    },
    Scenario {
        files: &[
            ("root.pem", "verify/root.pem"),
            ("int.pem", "verify/int.pem"),
        ],
        links: &[("e999ac23.0", "root.pem"), ("e999ac23.1", "int.pem")],
        options: &["-v"],
    },
    Scenario {
        files: &[
            ("root.pem", "verify/root.pem"),
            ("int.pem", "verify/int.pem"),
        ],
        links: &[("e999ac23.0", "nonexistent")],
        options: &["-v"],
    },
    Scenario {
        files: &[("int.pem", "verify/int.pem")],
        links: &[("e999ac23.0", "int.pem"), ("e999ac23.1", "int.pem")],
        options: &["-v"],
    },
    Scenario {
        files: &[("int.pem", "verify/int.pem")],
        links: &[("e999ac23.1", "int.pem"), ("e999ac23.r0", "int.pem")],
        options: &["-v"],
    },
    Scenario {
        files: &[
            ("root.pem", "verify/root.pem"),
            ("int.pem", "verify/int.pem"),
        ],
        links: &[("c974488b.0", "int.pem"), ("c974488b.1", "int.pem")],
        options: &["-v"],
    },
    Scenario {
        files: &[],
        links: &[
            ("00000001.0", "t"),
            ("00000001.r0", "t"),
            ("00000102.0", "t"),
            ("00000203.0", "t"),
            ("00000101.r0", "u"),
            ("00000100.r0", "u"),
            ("ffffffff.r0", "u"),
            ("00000001.5", "v"),
            ("00000001.10", "v"),
            ("0000000g.0", "x"),
        ],
        options: &["-v"],
    },
    Scenario {
        files: &[
            ("root.pem", "verify/root.pem"),
            ("int.pem", "verify/int.pem"),
        ],
        links: &[("b6d83937.0", "int.pem"), ("e999ac23.0", "int.pem")],
        options: &["-v"],
    },
    Scenario {
        files: &[("r.pem", "verify/root.pem")],
        links: &[("s.pem", "r.pem"), ("t.pem", "/nonexistent")],
        options: &["-v", "-compat"],
    },
];

/// Links made before the run are kept, numbered, or removed as the
/// oracle keeps, numbers, and removes them, case by case.
#[cfg(unix)]
#[test]
fn existing_links_end_as_the_oracles_do() {
    for_each_oracle("rehash links", |oracle| {
        let mut compared = 0;
        for scenario in SCENARIOS {
            let mut results = Vec::new();
            for binary in [oracle.path.as_path(), oxi_ssl()] {
                let dir = work_dir("rehash");
                let folder = dir.join("d");
                fs::create_dir(&folder).unwrap_or_else(|err| panic!("{err}"));
                for (name, from) in scenario.files {
                    fs::copy(fixtures().join(from), folder.join(name))
                        .unwrap_or_else(|err| panic!("{from}: {err}"));
                }
                for (name, target) in scenario.links {
                    std::os::unix::fs::symlink(target, folder.join(name))
                        .unwrap_or_else(|err| panic!("{name}: {err}"));
                }
                let mut args = vec!["rehash"];
                args.extend_from_slice(scenario.options);
                args.push("d");
                let ran = run(binary, &dir, &args);
                results.push((ran, listing(&folder)));
            }
            assert_eq!(results.get(1), results.first(), "{}", oracle.version);
            compared += 1;
        }
        compared
    });
}

/// A folder its user cannot write is skipped, and the others still done.
#[cfg(unix)]
#[test]
fn an_unwritable_folder_is_skipped() {
    use std::os::unix::fs::PermissionsExt;
    for_each_oracle("rehash unwritable", |oracle| {
        let mut results = Vec::new();
        for binary in [oracle.path.as_path(), oxi_ssl()] {
            let dir = work_dir("unwritable");
            for name in ["ro", "rw"] {
                fs::create_dir(dir.join(name)).unwrap_or_else(|err| panic!("{err}"));
                fs::copy(
                    fixtures().join("verify/root.pem"),
                    dir.join(name).join("r.pem"),
                )
                .unwrap_or_else(|err| panic!("{err}"));
            }
            fs::set_permissions(dir.join("ro"), fs::Permissions::from_mode(0o555))
                .unwrap_or_else(|err| panic!("{err}"));
            if fs::write(dir.join("ro").join("probe"), b"").is_ok() {
                eprintln!("SKIP: rehash unwritable: this user writes any folder");
                return 1;
            }
            let ran = run(binary, &dir, &["rehash", "-v", "ro", "rw"]);
            results.push((ran, listing(&dir.join("ro")), listing(&dir.join("rw"))));
        }
        assert_eq!(results.get(1), results.first(), "{}", oracle.version);
        1
    });
}

/// Makes a FIFO at `path`.
#[cfg(unix)]
fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo")
        .arg(path)
        .output_in_time()
        .unwrap_or_else(|err| panic!("mkfifo: {err}"))
        .status;
    assert!(status.success(), "mkfifo {}", path.display());
}

/// Runs `oxi-ssl rehash` in `dir` with a deadline short enough that a run
/// waiting on a FIFO fails the test in good time.
#[cfg(unix)]
fn rehash(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(oxi_ssl())
        .current_dir(dir)
        .arg("rehash")
        .args(args)
        .output_within(std::time::Duration::from_secs(60))
        .unwrap_or_else(|err| panic!("rehash {args:?}: {err}"));
    (
        output.status.code(),
        text(&output.stdout),
        text(&output.stderr),
    )
}

/// Where the oracle deletes what is not its link, oxi-ssl removes only
/// symbolic links (docs/research/cli-utils.md, "rehash"): a regular file
/// where a link goes stays and is reported, both failures counted, and a
/// stale link goes by the name it was read under, not by the name its
/// number makes, which can be a regular file or no file at all.
#[cfg(unix)]
#[test]
fn rehash_removes_only_symbolic_links() {
    let dir = work_dir("rehash-links-only");
    let folder = dir.join("d");
    fs::create_dir(&folder).unwrap_or_else(|err| panic!("{err}"));
    fs::copy(fixtures().join("verify/root.pem"), folder.join("root.pem"))
        .unwrap_or_else(|err| panic!("{err}"));
    fs::write(folder.join("c974488b.0"), b"keep").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(
        rehash(&dir, &["-v", "d"]),
        (
            Some(2),
            "Doing d\nlink root.pem -> c974488b.0\n".to_string(),
            "rehash: Can't unlink d/c974488b.0, Not a symbolic link\n\
             rehash: Can't symlink root.pem, File exists\n"
                .to_string()
        )
    );
    assert_eq!(listing(&folder), ["c974488b.0", "root.pem"]);
    assert_eq!(
        fs::read(folder.join("c974488b.0")).ok(),
        Some(b"keep".to_vec())
    );

    let dir = work_dir("rehash-stale-name");
    let folder = dir.join("d");
    fs::create_dir(&folder).unwrap_or_else(|err| panic!("{err}"));
    fs::write(folder.join("e999ac23.0"), b"keep").unwrap_or_else(|err| panic!("{err}"));
    std::os::unix::fs::symlink("gone.pem", folder.join("e999ac23.00"))
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(
        rehash(&dir, &["-v", "d"]),
        (
            Some(0),
            "Doing d\nunlink e999ac23.00\n".to_string(),
            String::new()
        )
    );
    assert_eq!(listing(&folder), ["e999ac23.0"]);

    // The oracle prints a stale link named in upper case as removed under
    // its lower-case name, and leaves it.
    let dir = work_dir("rehash-stale-upper");
    let folder = dir.join("d");
    fs::create_dir(&folder).unwrap_or_else(|err| panic!("{err}"));
    std::os::unix::fs::symlink("root.pem", folder.join("ABCDEF01.0"))
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(
        rehash(&dir, &["-v", "d"]),
        (
            Some(0),
            "Doing d\nunlink ABCDEF01.0\n".to_string(),
            String::new()
        )
    );
    assert_eq!(listing(&folder), Vec::<String>::new());

    // So does every name whose number is not written as it is made.
    let dir = work_dir("rehash-stale-numbers");
    let folder = dir.join("d");
    fs::create_dir(&folder).unwrap_or_else(|err| panic!("{err}"));
    let names = [
        "00000001.-1",
        "00000001.123456789012",
        "00000002.",
        "00000003.r",
        "00000004.R0",
    ];
    for (name, target) in names.iter().zip(["x", "w", "x", "x", "x"]) {
        std::os::unix::fs::symlink(target, folder.join(name))
            .unwrap_or_else(|err| panic!("{name}: {err}"));
    }
    let (code, stdout, stderr) = rehash(&dir, &["-v", "d"]);
    let mut removed: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("unlink "))
        .collect();
    removed.sort_unstable();
    assert_eq!(
        (code, removed, stderr),
        (Some(0), names.to_vec(), String::new())
    );
    assert_eq!(listing(&folder), Vec::<String>::new());
}

/// No name that holds something other than a regular file is opened: a
/// FIFO named as a folder is judged writable from its metadata, and among
/// the files a FIFO, which hangs the oracle, and a link to an endless
/// device are skipped with the warning the oracle gives the device.
#[cfg(unix)]
#[test]
fn rehash_opens_no_fifo_and_no_device() {
    let dir = work_dir("rehash-fifo");
    let folder = dir.join("d");
    fs::create_dir(&folder).unwrap_or_else(|err| panic!("{err}"));
    fs::copy(fixtures().join("verify/root.pem"), folder.join("root.pem"))
        .unwrap_or_else(|err| panic!("{err}"));
    mkfifo(&dir.join("fifo"));
    mkfifo(&folder.join("f.pem"));
    std::os::unix::fs::symlink("/dev/zero", folder.join("z.pem"))
        .unwrap_or_else(|err| panic!("{err}"));
    let skipped = |name: &str| {
        format!(
            "rehash: warning: skipping {name}, it does not contain exactly one certificate or CRL in PEM format\n"
        )
    };
    assert_eq!(
        rehash(&dir, &["-v", "fifo", "d"]),
        (
            Some(0),
            "Doing fifo\nDoing d\nlink root.pem -> c974488b.0\n".to_string(),
            skipped("f.pem") + &skipped("z.pem")
        )
    );
}

/// The exit code counts the failures and stops at 255, where the oracle's
/// wraps around to 0 at 256 failures.
#[cfg(unix)]
#[test]
fn rehash_failures_stop_at_255() {
    let dir = work_dir("rehash-255");
    for (count, code) in [(3, 3), (255, 255), (256, 255), (300, 255)] {
        let missing: Vec<String> = (0..count).map(|n| format!("m{n}")).collect();
        let args: Vec<&str> = missing.iter().map(String::as_str).collect();
        let (got, _, _) = rehash(&dir, &args);
        assert_eq!(got, Some(code), "{count} failures");
    }
}
