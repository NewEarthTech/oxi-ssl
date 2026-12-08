//! Differential tests of the `oxi-ssl rand` command against the `openssl`
//! oracles.
//!
//! Random output cannot match byte for byte, and the recorded corpus in
//! rust/app-cases/ checks its lengths only loosely, so these tests compare
//! its shape: the byte count of raw output, and for hex and base64 the
//! length and padding of every line and the final newline, with every
//! symbol in its alphabet. The `-out` and `-writerand` files get the same
//! checks, and the `-writerand` file's permissions must match.
//!
//! The binary is built as in cli_dgst.rs: `CARGO_BIN_EXE_oxi-ssl` exists
//! only for tests of the package that owns it.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::Oracle;

/// Byte counts: every one up to two base64 lines and past, then larger
/// ones, and the suffixed forms.
const COUNTS: &[&str] = &[
    "1", "2", "3", "4", "5", "15", "16", "17", "31", "32", "33", "46", "47", "48", "49", "50",
    "63", "64", "65", "95", "96", "97", "100", "143", "144", "145", "1000", "3071", "3072", "3073",
    "1K", "4K", "01",
];

/// The output options, alone and with `-n`.
const ENCODINGS: &[&[&str]] = &[
    &[],
    &["-hex"],
    &["-hex", "-n"],
    &["-base64"],
    &["-base64", "-n"],
    &["-n"],
];

/// The `oxi-ssl` binary, built on first use.
fn oxi_ssl() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .unwrap_or_else(|| panic!("{}: no target folder", env!("CARGO_TARGET_TMPDIR")));
        // The test runs from somewhere under the folder of its profile, as
        // <target>/debug/deps/ or <target>/debug/build/, by cargo version.
        let exe = std::env::current_exe().unwrap_or_else(|err| panic!("current_exe: {err}"));
        let dir = exe
            .ancestors()
            .find(|dir| dir.parent() == Some(target))
            .unwrap_or_else(|| panic!("{} is not under {}", exe.display(), target.display()));
        // `cargo test` builds with the test profile into `debug`.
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

/// A folder of its own for one binary's output files, removed when it is
/// dropped. Its name carries the process id and a count, so runs that
/// overlap never share one.
struct WorkDir(PathBuf);

impl std::ops::Deref for WorkDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn work_dir(name: &str) -> WorkDir {
    static MADE: AtomicUsize = AtomicUsize::new(0);
    let count = MADE.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_rand")
        .join(format!("{name}-{}-{count}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    WorkDir(dir)
}

fn run(binary: &Path, dir: &Path, args: &[&str]) -> Output {
    Command::new(binary)
        .current_dir(dir)
        .args(args)
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()))
}

/// What may be compared of random output: its length when raw; otherwise
/// each line's length and `=` padding and whether a newline ends it. Panics
/// on a symbol outside the alphabet.
fn shape(bytes: &[u8], args: &[&str]) -> String {
    let alphabet: fn(u8) -> bool = if args.contains(&"-hex") {
        |b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
    } else if args.contains(&"-base64") {
        |b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
    } else {
        return format!("{} raw bytes", bytes.len());
    };
    let (body, newline) = match bytes.strip_suffix(b"\n") {
        Some(body) => (body, "newline"),
        None => (bytes, "no newline"),
    };
    let lines: Vec<String> = body
        .split(|&b| b == b'\n')
        .map(|line| {
            assert!(
                line.iter().all(|&b| alphabet(b)),
                "{args:?}: {}",
                String::from_utf8_lossy(line)
            );
            let padding = line.iter().filter(|&&b| b == b'=').count();
            format!("{}+{padding}", line.len())
        })
        .collect();
    format!("{} {newline}", lines.join(","))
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

/// Whether the oracle takes `args`: 3.5 has no `-n`, which 4.1 has.
fn supports(oracle: &Oracle, args: &[&str]) -> bool {
    !args.contains(&"-n")
        || oracle
            .command()
            .args(["rand", "-n", "1"])
            .output_in_time()
            .is_ok_and(|output| output.status.success())
}

#[test]
fn output_has_the_oracles_shape_for_every_count_and_encoding() {
    for_each_oracle("rand", |oracle| {
        let dir = work_dir("stdout");
        let mut compared = 0;
        for encoding in ENCODINGS.iter().filter(|args| supports(oracle, args)) {
            for count in COUNTS {
                let mut args = vec!["rand"];
                args.extend_from_slice(encoding);
                args.push(count);
                let theirs = run(&oracle.path, &dir, &args);
                let ours = run(oxi_ssl(), &dir, &args);
                assert_eq!(
                    (ours.status.code(), theirs.status.success()),
                    (theirs.status.code(), true),
                    "{}: {args:?}",
                    oracle.version
                );
                assert_eq!(
                    shape(&ours.stdout, &args),
                    shape(&theirs.stdout, &args),
                    "{}: {args:?}",
                    oracle.version
                );
                compared += 1;
            }
        }
        compared
    });
}

/// `-out` writes what stdout would get, and `-writerand` writes 1,024 bytes
/// that only their owner can read.
#[test]
fn out_and_writerand_files_match_the_oracles() {
    for_each_oracle("rand files", |oracle| {
        let mut compared = 0;
        for encoding in ENCODINGS.iter().filter(|args| supports(oracle, args)) {
            let mut args = vec!["rand", "-out", "out.bin", "-writerand", "seed.bin"];
            args.extend_from_slice(encoding);
            args.push("100");
            let mut shapes = Vec::new();
            for (name, binary) in [("theirs", oracle.path.as_path()), ("ours", oxi_ssl())] {
                let dir = work_dir(name);
                let output = run(binary, &dir, &args);
                assert!(output.status.success(), "{name}: {args:?}");
                assert!(output.stdout.is_empty(), "{name}: {args:?}: stdout");
                let out = fs::read(dir.join("out.bin")).unwrap_or_default();
                let seed = dir.join("seed.bin");
                let seed_len = fs::metadata(&seed).map_or(0, |meta| meta.len());
                shapes.push((shape(&out, &args), seed_len, owner_only(&seed)));
            }
            assert_eq!(
                shapes.first(),
                shapes.get(1),
                "{}: {args:?}",
                oracle.version
            );
            compared += 1;
        }
        compared
    });
}

#[cfg(unix)]
fn owner_only(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o077 == 0)
}

#[cfg(not(unix))]
fn owner_only(_: &Path) -> bool {
    true
}
