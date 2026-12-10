//! `oxi-ssl ocsp` against every oracle: the offline forms run by both
//! binaries over OCSP part 1's fixtures, and the live pairings over
//! loopback, oxi-ssl's client against the oracle's responder and the
//! oracle's client against oxi-ssl's.
//!
//! Offline, each command line runs under the oracle and under oxi-ssl in
//! the fixture folder, and the exit code, stdout and stderr must match
//! once the oracle's error-stack lines are dropped (oxi-ssl prints none).
//! A responder's output holds the time it ran, so its dates are masked
//! (but for revocation times, which the index gives), and so are signature
//! dumps, which 3.5.10 lays out 18 octets to a line and which change with
//! the time signed. 3.5.10 also words two things
//! otherwise than 4.1.1, the parity target: "Could not find" where 4.1.1
//! says "Could not find or decode", and an EC key's size without its
//! security level; against it those lines are compared in its words.
//! Every verdict of
//! `verdicts.tsv` (part 1's 254 `-respin` runs) is among the lines.
//!
//! Live, each scenario runs three ways per oracle: the oracle on both
//! sides (the reference), oxi-ssl's client against the oracle's
//! responder, and the oracle's client against oxi-ssl's responder. Each
//! server listens on a port of its own choosing (`-port 0`), which its
//! `ACCEPT` line names, and serves `-nrequest` requests. The clients'
//! output, dates masked, and the servers' stderr and exit codes must
//! match the reference. Every process runs under a deadline and is
//! stopped by its handle.
//!
//! Over TLS, oxi-ssl's client and the oracle's post to a TLS responder
//! this test runs on loopback with oxi-ssl-tls, whose certificate no
//! client trusts and which answers with a fixture response: both must send
//! the same request, name the host by SNI alike, and print the same
//! (`https_requests_match_the_oracles`); and through a `CONNECT` proxy the
//! test runs too, the same tunnel request and the same lines for each of
//! the proxy's answers (`https_through_a_proxy_matches_the_oracles`).
//! `s_client -proxy` reads the proxy's answer by the same rule, and is
//! held to it through the same proxy
//! (`s_client_reads_the_connect_answer_as_the_oracles_do`).
//!
//! [`DIFFERENCES`] lists what oxi-ssl prints otherwise, with its rule
//! (docs/research/cli-ocsp.md); the test fails when one no longer
//! differs. The binary is built as in cli_dgst.rs.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use oxi_ssl_conformance::{BUILD_DEADLINE, CommandDeadline, kat::vectors_dir, oracles};

/// How long any process may run.
const DEADLINE: Duration = Duration::from_secs(90);

/// A place oxi-ssl prints otherwise than the oracles, by a rule.
struct Difference {
    /// The command line, as in [`OFFLINE`].
    args: &'static str,
    rule: &'static str,
}

const DIFFERENCES: &[Difference] = &[Difference {
    args: "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text -rcid sha256",
    rule: "-rcid: the oracles write serial number 0 in each CertID they hash again; oxi-ssl keeps the request's (RFC 6960 section 4.1.1)",
}];

/// Command lines beyond the verdicts: printing, building, refusals, and the
/// index responder offline.
const OFFLINE: &[&str] = &[
    "-respin responses/ca.der -text -noverify",
    "-respin responses/all.der -resp_text -noverify",
    "-respin responses/family/ML-DSA-44.der -resp_text -noverify",
    "-respin crafted/revoked-reason-7.der -resp_text -noverify",
    "-respin crafted/single-extension.der -resp_text -noverify",
    "-reqin requests/signed.der -req_text",
    "-reqin requests/signed-other.der -req_text",
    "-reqin requests/plain.der -req_text",
    "-reqin requests/sha512.der -req_text",
    "-issuer certs/ca.pem -serial 0x10 -no_nonce -req_text",
    "-issuer certs/ca.pem -serial -5 -no_nonce -req_text",
    "-issuer certs/ca.pem -sha256 -serial 16 -cert certs/leaf17.pem -sha512 -serial 18 -no_nonce -req_text",
    "-issuer certs/ca.pem -serial 16 -no_nonce -signer certs/resp-ED25519.pem -signkey keys/resp-ED25519.pem -req_text",
    "-issuer certs/ca.pem -serial 16 -no_nonce -signer certs/resp-ED25519.pem -signkey keys/resp-ED25519.pem -sign_other certs/int.pem -req_text",
    "-issuer certs/ca.pem -serial 16 -no_nonce -signer certs/resp-ED25519.pem -signkey keys/resp-ED25519.pem -no_certs -req_text",
    "-reqin requests/no-nonce.der -signer certs/resp-ED25519.pem -signkey keys/resp-ED25519.pem -req_text",
    "-issuer certs/ca.pem -serial abc",
    "-issuer certs/ca.pem -serial 1x",
    "-cert certs/leaf16.pem",
    "-serial 16",
    "-issuer keys/ca.pem",
    "-issuer nosuch.pem",
    "-issuer certs/ca.pem -cert nosuch.pem",
    "-issuer certs/ca.pem -shake256 -serial 16 -no_nonce",
    "-issuer certs/ca.pem -nosuch -serial 1",
    "-issuer certs/ca.pem -serial 16 -signer certs/resp-RSA.pem -signkey keys/resp-P-256.pem -no_nonce",
    "-issuer certs/ca.pem -serial 16 -no_nonce -signer nosuch.pem",
    "-issuer certs/ca.pem -serial 16 -no_nonce -signer certs/resp-RSA.pem",
    "-respin crafted/stale.der -CAfile certs/ca.pem -issuer certs/ca.pem -cert certs/leaf16.pem -cert certs/leaf17.pem",
    "-respin crafted/stale.der -CAfile certs/ca.pem -issuer certs/ca.pem -cert certs/leaf16.pem -validity_period 0x7fffffff -no_nonce",
    "-respin responses/ndays.der -CAfile certs/ca.pem -issuer certs/ca.pem -cert certs/leaf16.pem -status_age 1 -no_nonce",
    "-respin responses/status/01.der -resp_text -respout /dev/null",
    "-respin responses/status/01.der -ignore_err -noverify",
    "-respin responses/status/00.der -resp_text -noverify",
    "-reqin requests/plain.der -respin responses/ca.der -CAfile certs/ca.pem",
    "-reqin requests/plain.der -respin responses/ca-no-nonce.der -CAfile certs/ca.pem -issuer certs/ca.pem -cert certs/leaf16.pem",
    "-reqin nosuch.der",
    "-reqin certs/ca.pem",
    "-respin nosuch.der",
    "-respin certs/ca.pem",
    "-respin responses/ca.der -noverify -respout /nonexistent/r",
    "-out /nonexistent/x -respin responses/ca.der",
    "-issuer certs/ca.pem -serial 16 -no_nonce -CAfile x10 -respin responses/ca.der -noverify",
    "-issuer certs/ca.pem -serial 16 -no_nonce -VAfile x8 -respin responses/ca.der",
    "-issuer certs/ca.pem -serial 16 -no_nonce -CAfile x10 -reqout /dev/null",
    "-url ftp://x/",
    "-url HTTP://x/",
    "-url http://x:70000/",
    "-issuer certs/ca.pem -serial 16 -header foo -url http://127.0.0.1:1/",
    "-url http://127.0.0.1:1/",
    "-host 127.0.0.1:1",
    "-port 1",
    "-validity_period abc -respin responses/ca.der -noverify",
    "-validity_period -1 -respin responses/ca.der -noverify",
    "-status_age 0 -respin responses/ca.der -noverify",
    "-status_age 2147483648 -respin responses/ca.der -noverify",
    "-timeout 0 -respin responses/ca.der -noverify",
    "-rcid nosuch -respin responses/ca.der -noverify",
    "-respin responses/ca.der -noverify extra",
    "",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/plain.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/all.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/three.der -text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/mixed.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -serial 17 -serial 99 -no_nonce -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text -resp_key_id",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text -resp_no_certs",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-ED25519.pem -rkey keys/resp-ED25519.pem -rother certs/int.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text -nmin 5",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text -ndays 1 -nmin 30",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text -rcid sha256",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -rmd sha256 -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-P-256.pem -rkey keys/resp-P-256.pem -issuer certs/ca.pem -serial 16 -no_nonce -rmd sha384 -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-P-256.pem -rkey keys/resp-P-256.pem -issuer certs/ca.pem -serial 16 -no_nonce -rmd shake256 -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-P-256.pem -rkey keys/resp-P-256.pem -issuer certs/ca.pem -serial 16 -no_nonce -rsigopt nonce-type:1 -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-RSA.pem -rkey keys/resp-RSA.pem -issuer certs/ca.pem -serial 16 -no_nonce -rsigopt rsa_padding_mode:pss -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-ED25519.pem -rkey keys/resp-ED25519.pem -issuer certs/ca.pem -serial 16 -no_nonce -rsigopt nonce-type:1 -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-ML-DSA-44.pem -rkey keys/resp-ML-DSA-44.pem -issuer certs/ca.pem -serial 16 -no_nonce -rsigopt deterministic:1 -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-P-256.pem -rkey keys/resp-P-256.pem -issuer certs/ca.pem -serial 16 -no_nonce -rsigopt bogus:1 -resp_text",
    "-index inputs/index.txt -CA certs/ca2.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text",
    "-index inputs/index.txt -CA certs/ca-bundle.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/resp-RSA.pem -issuer certs/ca.pem -serial 16 -no_nonce",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -issuer certs/ca.pem -serial 16",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner nosuch.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey nosuch.pem -rother nosuch2.pem -issuer certs/ca.pem -serial 16",
    "-index inputs/index.txt -CA nosuch.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16",
    "-index inputs/index.txt -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16",
    "-index nosuch.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 16 -no_nonce -badsig -respout /dev/null",
    "-index inputs/index-edges.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -issuer certs/ca.pem -serial 0x70 -serial 0x71 -serial 0x72 -serial 0x73 -serial 0x74 -serial 0x75 -serial 0x76 -no_nonce -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/unknown-hash.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/sha1-unknown-hash.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/empty.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-P-256.pem -rkey keys/resp-P-256.pem -reqin requests/empty.der -rsigopt nonce-type:1 -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/resp-P-256.pem -rkey keys/resp-P-256.pem -reqin requests/unknown-hash.der -rsigopt nonce-type:1 -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/empty-nonce.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/md5.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/ripemd160.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/blake2b512.der -resp_text",
    "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -reqin requests/blake2s256.der -resp_text",
    "-issuer certs/ca.pem -md5 -serial 16 -ripemd160 -serial 17 -blake2b512 -serial 18 -no_nonce -req_text",
    "-reqin requests/empty-nonce.der -req_text",
    "-reqin requests/empty.der -req_text",
    "-respin crafted/basic-not-der.der -resp_text -noverify",
    "-respin crafted/padded-serial.der -resp_text -noverify",
    "-respin crafted/other-type.der -resp_text -noverify",
    "-respin crafted/duplicate-revoked-good.der -resp_text -noverify",
];

/// The `oxi-ssl` binary, built on first use as cli_dgst.rs builds it.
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

/// OCSP part 1's fixture folder.
fn fixtures() -> PathBuf {
    vectors_dir().join("oracle").join("4.1.1").join("ocsp")
}

/// A command in the fixture folder, with no configuration and no proxy.
fn command(program: &Path, args: &[String]) -> Command {
    let mut command = Command::new(program);
    command
        .arg("ocsp")
        .args(args)
        .current_dir(fixtures())
        .env("OPENSSL_CONF", "/dev/null")
        .env("LC_ALL", "C")
        .env("no_proxy", "127.0.0.1")
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTPS_PROXY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Reads a pipe to its end on a thread of its own.
fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        bytes
    })
}

/// Waits for `child` to end, killing it past the deadline.
fn wait(child: &mut Child) -> std::process::ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            return child.wait().expect("wait");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Runs `program ocsp args` to its end under the deadline.
fn run(program: &Path, args: &[String]) -> Output {
    run_with(program, args, &[])
}

/// Environment variables, each a name and a value.
type Env<'a> = &'a [(&'a str, &'a str)];

/// [`run`] with the environment variables `env` set too.
fn run_with(program: &Path, args: &[String], env: Env) -> Output {
    let mut command = command(program, args);
    command.envs(env.iter().copied());
    let mut child = command.spawn().expect("spawns");
    let stdout = drain(child.stdout.take().expect("stdout"));
    let stderr = drain(child.stderr.take().expect("stderr"));
    let status = wait(&mut child);
    Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    }
}

/// Whether `line` is one of the oracle's error-stack lines.
fn is_stack(line: &str) -> bool {
    line.split_once(":error:")
        .is_some_and(|(head, _)| !head.is_empty() && head.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether `line` is a line of a signature or key dump: hex pairs joined
/// by colons, or the last pair alone.
fn is_dump(line: &str) -> bool {
    let trimmed = line.trim();
    let pair = |text: &str| text.len() == 2 && text.bytes().all(|b| b.is_ascii_hexdigit());
    pair(trimmed)
        || (trimmed.contains(':') && trimmed.split(':').all(|part| part.is_empty() || pair(part)))
}

/// Text with the oracle's error-stack lines dropped and, when `mask`,
/// dates and dumps replaced; `legacy` puts 4.1.1's wording in 3.5.10's.
fn clean(bytes: &[u8], mask: bool, legacy: bool) -> String {
    String::from_utf8_lossy(bytes)
        .split_inclusive('\n')
        .filter(|line| !is_stack(line) && !(mask && is_dump(line)))
        .map(|line| {
            let line = if mask {
                mask_dates(line)
            } else {
                line.to_string()
            };
            if !legacy {
                return line;
            }
            let line = line.replace("Could not find or decode ", "Could not find ");
            match line.find(" bit field, ") {
                Some(at) => format!("{} bit)\n", &line[..at]),
                None => line,
            }
        })
        .collect()
}

/// Each `Mmm dd hh:mm:ss yyyy GMT` replaced by `DATE`, but on a revocation
/// time's line.
fn mask_dates(line: &str) -> String {
    if line.contains("Revocation Time:") {
        return line.to_string();
    }
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(" GMT") {
        let start = at.saturating_sub(20);
        let candidate = rest.as_bytes().get(start..at).unwrap_or_default();
        if candidate.len() == 20 && candidate[3] == b' ' && candidate[9] == b':' {
            out.push_str(&rest[..start]);
            out.push_str("DATE");
        } else {
            out.push_str(&rest[..at + 4]);
        }
        rest = &rest[at + 4..];
    }
    out.push_str(rest);
    out
}

fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(String::from).collect()
}

/// Every offline command line: the verdicts, then [`OFFLINE`].
fn offline_lines() -> Vec<String> {
    let verdicts = std::fs::read_to_string(fixtures().join("verdicts.tsv")).expect("verdicts");
    verdicts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            Some(format!("-respin {} {}", fields.next()?, fields.next()?))
        })
        .chain(OFFLINE.iter().map(|line| (*line).to_string()))
        .collect()
}

#[test]
fn offline_runs_match_both_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle");
        return;
    }
    let lines = offline_lines();
    let mut failures = Vec::new();
    let mut differing = std::collections::BTreeSet::new();
    for oracle in &oracles {
        let mut alike = 0;
        for line in &lines {
            let args = words(line);
            let legacy = !oracle.at_least(4, 1);
            let mask = line.contains("-index") || line.contains("text") || legacy;
            let clean = |bytes: &[u8]| clean(bytes, mask, legacy);
            let theirs = run(&oracle.path, &args);
            let ours = run(oxi_ssl(), &args);
            let same = theirs.status.code() == ours.status.code()
                && clean(&theirs.stdout) == clean(&ours.stdout)
                && clean(&theirs.stderr) == clean(&ours.stderr);
            if same {
                alike += 1;
            } else if DIFFERENCES.iter().any(|difference| difference.args == line) {
                differing.insert(line.clone());
            } else {
                failures.push(format!(
                    "{} [{line}]\n  exit {:?} vs {:?}\n  oracle out {:?}\n  oxi out {:?}\n  oracle err {:?}\n  oxi err {:?}",
                    oracle.version,
                    theirs.status.code(),
                    ours.status.code(),
                    clean(&theirs.stdout),
                    clean(&ours.stdout),
                    clean(&theirs.stderr),
                    clean(&ours.stderr),
                ));
            }
        }
        eprintln!(
            "{}: {alike} of {} offline runs alike",
            oracle.version,
            lines.len()
        );
    }
    for difference in DIFFERENCES {
        assert!(
            differing.contains(difference.args),
            "no longer differs: {} ({})",
            difference.args,
            difference.rule
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A server started with `-port 0`, and the port its `ACCEPT` line names.
struct Server {
    child: Child,
    port: u16,
    stdout: mpsc::Receiver<String>,
}

impl Server {
    fn start(program: &Path, extra: &[&str]) -> Self {
        let mut args = words(
            "-index inputs/index.txt -CA certs/ca.pem -rsigner certs/ca.pem -rkey keys/ca.pem -port 0",
        );
        args.extend(extra.iter().map(|arg| (*arg).to_string()));
        let mut command = command(program, &args);
        // A process group of its own, so the children an oracle's `-multi`
        // starts are stopped with it.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command.spawn().expect("spawns");
        let stdout = child.stdout.take().expect("stdout");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let Ok(accept) = lines.recv_timeout(Duration::from_secs(30)) else {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{} printed no ACCEPT line", program.display());
        };
        let port = accept
            .strip_prefix("ACCEPT 0.0.0.0:")
            .and_then(|rest| rest.split(' ').next())
            .and_then(|port| port.parse().ok())
            .unwrap_or_else(|| panic!("ACCEPT line {accept:?}"));
        Self {
            child,
            port,
            stdout: lines,
        }
    }

    /// Waits for the server to end, and returns its exit code, its stdout
    /// after the ACCEPT line, and its stderr.
    fn finish(mut self) -> (Option<i32>, String, String) {
        let stderr = drain(self.child.stderr.take().expect("stderr"));
        let status = wait(&mut self.child);
        let mut out = String::new();
        while let Ok(line) = self.stdout.recv_timeout(Duration::from_secs(1)) {
            out.push_str(&line);
            out.push('\n');
        }
        let err = String::from_utf8_lossy(&stderr.join().unwrap_or_default()).into_owned();
        (status.code(), out, err)
    }

    /// Stops a `-multi` server, which runs until stopped: its whole process
    /// group, the oracle's children with it, which the group's id names
    /// since the server leads it.
    fn stop(mut self) {
        #[cfg(unix)]
        {
            let group = format!("-{}", self.child.id());
            let _ = Command::new("kill")
                .args(["-KILL", "--", &group])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status_in_time();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A request for the fixture CA's certificate 16, posted.
fn good_request() -> Vec<u8> {
    let request = std::fs::read(fixtures().join("requests").join("plain.der")).expect("request");
    [
        format!(
            "POST / HTTP/1.0\r\nContent-Length: {}\r\n\r\n",
            request.len()
        )
        .as_bytes(),
        &request,
    ]
    .concat()
}

/// One live scenario: the server's options, then each client's. A
/// `-multi` server runs until stopped, and its stderr is the oracle's
/// children's, so only the clients are compared; the oracles take `-multi`
/// on POSIX systems alone, so elsewhere the scenario is not run.
struct Scenario {
    name: &'static str,
    server: &'static [&'static str],
    clients: &'static [&'static str],
    multi: bool,
}

const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "index with a nonce",
        server: &["-nrequest", "1"],
        clients: &[
            "-issuer certs/ca.pem -cert certs/leaf16.pem -cert certs/leaf17.pem -cert certs/leaf18.pem -CAfile certs/ca.pem",
        ],
        multi: false,
    },
    Scenario {
        name: "index without a nonce",
        server: &["-nrequest", "1"],
        clients: &[
            "-issuer certs/ca.pem -serial 16 -serial 0x2C -serial 0x50 -serial 99 -no_nonce -CAfile certs/ca.pem",
        ],
        multi: false,
    },
    Scenario {
        name: "by key",
        server: &["-nrequest", "1", "-resp_key_id"],
        clients: &["-issuer certs/ca.pem -serial 17 -no_nonce -CAfile certs/ca.pem -resp_text"],
        multi: false,
    },
    Scenario {
        name: "delegated signer",
        server: &[
            "-nrequest",
            "1",
            "-rsigner",
            "certs/resp-ED25519.pem",
            "-rkey",
            "keys/resp-ED25519.pem",
        ],
        clients: &["-issuer certs/ca.pem -serial 16 -CAfile certs/ca.pem"],
        multi: false,
    },
    Scenario {
        name: "multi",
        server: &["-nrequest", "3", "-multi", "2"],
        clients: &[
            "-issuer certs/ca.pem -serial 16 -CAfile certs/ca.pem",
            "-issuer certs/ca.pem -serial 17 -CAfile certs/ca.pem -path /ocsp",
            "-issuer certs/ca.pem -serial 18 -CAfile certs/ca.pem",
        ],
        multi: true,
    },
    Scenario {
        name: "answers that fail",
        server: &["-ignore_err", "-nrequest", "3"],
        clients: &[
            "-reqin requests/unknown-hash.der -CAfile certs/ca.pem",
            "-reqin requests/empty.der -CAfile certs/ca.pem",
            "-issuer certs/ca.pem -serial 16 -CAfile certs/ca.pem",
        ],
        multi: false,
    },
    Scenario {
        name: "a failed answer ends",
        server: &[],
        clients: &["-reqin requests/sha1-unknown-hash.der -CAfile certs/ca.pem"],
        multi: false,
    },
    Scenario {
        name: "nrequest",
        server: &["-nrequest", "3", "-ndays", "1"],
        clients: &[
            "-issuer certs/ca.pem -serial 16 -CAfile certs/ca.pem",
            "-issuer certs/ca.pem -serial 17 -CAfile certs/ca.pem -header X-A=b",
            "-issuer certs/ca.pem -sha256 -serial 18 -CAfile certs/ca.pem",
        ],
        multi: false,
    },
];

/// The output of each client, then of the server, when `server` answers
/// `client`; even-numbered clients reach it by `-url`, odd ones by
/// `-host`.
fn live(server: &Path, client: &Path, scenario: &Scenario) -> Vec<String> {
    let started = Server::start(server, scenario.server);
    let mut outputs = Vec::new();
    for (index, options) in scenario.clients.iter().enumerate() {
        let mut args = words(options);
        if index % 2 == 0 {
            args.extend([
                "-url".to_string(),
                format!("http://127.0.0.1:{}/", started.port),
            ]);
        } else {
            args.extend(["-host".to_string(), format!("127.0.0.1:{}", started.port)]);
        }
        let output = run(client, &args);
        outputs.push(format!(
            "client {index}: exit {:?}\n{}{}",
            output.status.code(),
            clean(&output.stdout, true, true),
            clean(&output.stderr, true, true)
        ));
    }
    if scenario.multi {
        started.stop();
        return outputs;
    }
    let (code, out, err) = started.finish();
    outputs.push(format!(
        "server: exit {code:?}\n{}{}",
        clean(out.as_bytes(), true, true),
        clean(err.as_bytes(), true, true)
    ));
    outputs
}

#[test]
fn live_pairings_match_the_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle");
        return;
    }
    let mut failures = Vec::new();
    for oracle in &oracles {
        let mut table = Vec::new();
        for scenario in SCENARIOS
            .iter()
            .filter(|scenario| cfg!(unix) || !scenario.multi)
        {
            let reference = live(&oracle.path, &oracle.path, scenario);
            let our_client = live(&oracle.path, oxi_ssl(), scenario);
            let our_server = live(oxi_ssl(), &oracle.path, scenario);
            let client_ok = our_client == reference;
            let server_ok = our_server == reference;
            table.push(format!(
                "  {:<24} oxi-ssl client: {}  oxi-ssl server: {}",
                scenario.name,
                if client_ok { "alike" } else { "DIFFERS" },
                if server_ok { "alike" } else { "DIFFERS" }
            ));
            if !client_ok {
                failures.push(format!(
                    "{} {} (oxi-ssl client)\n{reference:#?}\n{our_client:#?}",
                    oracle.version, scenario.name
                ));
            }
            if !server_ok {
                failures.push(format!(
                    "{} {} (oxi-ssl server)\n{reference:#?}\n{our_server:#?}",
                    oracle.version, scenario.name
                ));
            }
        }
        eprintln!("{}:\n{}", oracle.version, table.join("\n"));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Sends `bytes` to `port` and reads the reply to its end.
fn exchange(port: u16, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connects");
    stream.set_read_timeout(Some(DEADLINE)).expect("timeout");
    let _ = stream.write_all(bytes);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    reply
}

/// Hostile clients against oxi-ssl's responder: a line past the limit, a
/// DER length past the limit, fifty clients at once that send nothing, and
/// one that sends half a line. Eight readers each drop a silent client
/// after two seconds, so the good request after them is answered in about
/// fourteen.
#[test]
fn the_responder_stands_up_to_hostile_clients() {
    let server = Server::start(oxi_ssl(), &["-ignore_err", "-timeout", "2", "-multi", "8"]);
    let good = good_request();
    let long = [
        b"POST /".as_slice(),
        &vec![b'a'; 1 << 20],
        b" HTTP/1.0\r\n\r\n",
    ]
    .concat();
    assert!(exchange(server.port, &long).starts_with(b"HTTP/1.0 400 Bad Request\r\n"));
    let huge = b"POST / HTTP/1.0\r\n\r\n\x30\x84\x40\x00\x00\x00";
    assert!(exchange(server.port, huge).starts_with(b"HTTP/1.0 400 Bad Request\r\n"));
    let idle: Vec<TcpStream> = (0..50)
        .filter_map(|_| TcpStream::connect(("127.0.0.1", server.port)).ok())
        .collect();
    let mut partial = TcpStream::connect(("127.0.0.1", server.port)).expect("connects");
    let _ = partial.write_all(b"POST / HTTP/1.0\r\n");
    assert!(exchange(server.port, &good).starts_with(b"HTTP/1.0 200 OK\r\n"));
    drop(idle);
    drop(partial);
    assert!(exchange(server.port, &good).starts_with(b"HTTP/1.0 200 OK\r\n"));
    server.stop();
}

/// Clients that send more than the request, as one whose request is
/// refused unread does, against oxi-ssl's responder. Closing a connection
/// with input unread resets it, and on Windows the reset discards an
/// answer the client has not read yet, so the server reads on after each
/// answer until the client closes, for a while, or for so many bytes.
///
/// The first client sends more a tenth of a second after its answer, a
/// tenth of the server's wait, then closes. The second sends without end,
/// and the server stops reading it after the bound, long before its time
/// is up. The third never closes, and its answer is the last, after which
/// the server ends. The first and the third must end without a reset, the
/// third once the server has ended.
#[test]
fn the_responder_reads_what_is_left_before_it_closes() {
    let server = Server::start(oxi_ssl(), &["-nrequest", "3"]);
    let more = [good_request(), vec![b'x'; 32 << 10]].concat();
    let connect = || {
        let stream = TcpStream::connect(("127.0.0.1", server.port)).expect("connects");
        stream.set_read_timeout(Some(DEADLINE)).expect("timeout");
        stream.set_write_timeout(Some(DEADLINE)).expect("timeout");
        stream
    };
    let answer = |stream: &mut TcpStream| {
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .expect("the answer comes whole");
        assert!(reply.starts_with(b"HTTP/1.0 200 OK\r\n"));
    };

    let mut first = connect();
    first.write_all(&more).expect("sends");
    answer(&mut first);
    std::thread::sleep(Duration::from_millis(100));
    first.write_all(&more).expect("sends after the answer");
    let _ = first.shutdown(std::net::Shutdown::Write);

    let mut flood = connect();
    let mut pump = flood.try_clone().expect("clones");
    let (sender, sent) = mpsc::channel();
    std::thread::spawn(move || {
        let chunk = vec![b'x'; 64 << 10];
        let mut total = 0;
        if pump.write_all(&good_request()).is_ok() {
            while let Ok(written) = pump.write(&chunk) {
                total += written;
            }
        }
        let _ = sender.send(total);
    });
    let _ = flood.read_to_end(&mut Vec::new());
    let total = sent
        .recv_timeout(DEADLINE)
        .expect("the server stops reading");
    // The sockets' buffers, a few MiB, take what the server does not read.
    assert!(total < 64 << 20, "{total} bytes went in");

    let mut last = connect();
    last.write_all(&more).expect("sends");
    answer(&mut last);
    let (code, _, _) = server.finish();
    assert_eq!(code, Some(0));
    assert!(
        first.take_error().expect("error").is_none(),
        "the first connection was reset"
    );
    assert!(
        last.take_error().expect("error").is_none(),
        "the last connection was reset"
    );
}

/// A TLS responder on loopback that answers up to `connections` requests,
/// one per connection, each with `response` in a `200` answer, under the
/// delegated Ed25519 responder's certificate, which no client is given to
/// trust; it keeps each request's SNI and bytes. Waiting for a connection,
/// and every read and write, runs under the deadline, and the wait ends
/// once [`TlsResponder::finish`] says the clients are done, so a client
/// that never connects fails the test rather than hanging it.
struct TlsResponder {
    port: u16,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    seen: std::thread::JoinHandle<Vec<(Option<String>, Vec<u8>)>>,
}

impl TlsResponder {
    fn start(connections: usize, response: Vec<u8>) -> Self {
        use oxi_ssl::pkcs::PrivateKey;
        use oxi_ssl::tls::{CertifiedKey, ServerConfig, Stream};
        use oxi_ssl::x509::Certificate;
        use std::sync::Arc;
        let read = |path: &str| std::fs::read(fixtures().join(path)).expect("fixture");
        let certificate = Certificate::from_pem(&read("certs/resp-ED25519.pem")).expect("cert");
        let key = PrivateKey::from_pem(&read("keys/resp-ED25519.pem")).expect("key");
        let config = Arc::new(
            ServerConfig::builder(vec![
                CertifiedKey::new(vec![certificate], key).expect("pair"),
            ])
            .build()
            .expect("server config"),
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("binds");
        listener.set_nonblocking(true).expect("non-blocking");
        let port = listener.local_addr().expect("address").port();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let clients_done = Arc::clone(&done);
        let mut answer = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\n\r\n",
            response.len()
        )
        .into_bytes();
        answer.extend_from_slice(&response);
        let seen = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..connections {
                let Some(tcp) = accept(&listener, &clients_done) else {
                    break;
                };
                let _ = tcp.set_nonblocking(false);
                let _ = tcp.set_read_timeout(Some(DEADLINE));
                let _ = tcp.set_write_timeout(Some(DEADLINE));
                let Ok(mut stream) = Stream::accept(Arc::clone(&config), tcp) else {
                    seen.push((None, Vec::new()));
                    continue;
                };
                let name = stream.connection().server_name().map(str::to_string);
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buffer) {
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..n]);
                    if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&request[..end]).to_lowercase();
                        let length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .and_then(|value| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if request.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                let _ = stream.write_all(&answer);
                let _ = stream.close();
                seen.push((name, request));
            }
            seen
        });
        Self { port, done, seen }
    }

    /// The SNI and bytes of every request, once the clients have run.
    fn finish(self) -> Vec<(Option<String>, Vec<u8>)> {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        self.seen.join().expect("responder")
    }
}

/// The next connection to `listener`, which does not block, polled until
/// the deadline, or until `done` and none is waiting.
fn accept(
    listener: &std::net::TcpListener,
    done: &std::sync::atomic::AtomicBool,
) -> Option<TcpStream> {
    if listener.set_nonblocking(true).is_err() {
        return None;
    }
    let started = Instant::now();
    loop {
        match listener.accept() {
            Ok((tcp, _)) => return Some(tcp),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if done.load(std::sync::atomic::Ordering::SeqCst) || started.elapsed() > DEADLINE {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

/// A server on loopback that speaks plain HTTP: to each connection, until
/// `done`, it answers whatever arrives with an empty `200`.
fn plain_http_server() -> (
    u16,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::thread::JoinHandle<()>,
) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("binds");
    listener.set_nonblocking(true).expect("non-blocking");
    let port = listener.local_addr().expect("address").port();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = std::sync::Arc::clone(&done);
    let server = std::thread::spawn(move || {
        while let Some(mut tcp) = accept(&listener, &stop) {
            let _ = tcp.set_nonblocking(false);
            let _ = tcp.set_read_timeout(Some(DEADLINE));
            let _ = tcp.set_write_timeout(Some(DEADLINE));
            let mut buffer = [0u8; 4096];
            let _ = tcp.read(&mut buffer);
            let _ = tcp.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    (port, done, server)
}

/// How the test proxy answers a `CONNECT`.
#[derive(Clone, Copy, Debug)]
enum ProxyAnswer {
    /// `200` with LF line ends and a header line, then a tunnel to the
    /// responder's port.
    Tunnel,
    /// These bytes, then the connection closed.
    Says(&'static [u8]),
    /// Nothing, until the client closes.
    Silent,
    /// These bytes one at a time, 20 ms apart, then nothing, until the
    /// client closes.
    Trickles(&'static [u8]),
    /// `200` after 1.5 seconds, then nothing, until the client closes.
    LateThenSilent,
    /// `200` and a header line, then, 4.5 seconds later, the blank line
    /// and an HTTP answer where a TLS server would speak, until the client
    /// closes: a client still reading when they come says the server does
    /// not speak TLS.
    LateHeaders,
}

/// A `CONNECT` proxy on loopback that answers each connection, until
/// `done`, as its [`ProxyAnswer`] says, and keeps each request's head.
/// Every read and write runs under the deadline, and the wait for a
/// connection ends at `done`.
struct ConnectProxy {
    port: u16,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    seen: std::thread::JoinHandle<Vec<Vec<u8>>>,
}

impl ConnectProxy {
    fn start(answer: ProxyAnswer, upstream: u16) -> Self {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("binds");
        let port = listener.local_addr().expect("address").port();
        let done = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&done);
        let seen = std::thread::spawn(move || {
            let mut seen = Vec::new();
            while let Some(mut tcp) = accept(&listener, &stop) {
                let _ = tcp.set_nonblocking(false);
                let _ = tcp.set_read_timeout(Some(DEADLINE));
                let _ = tcp.set_write_timeout(Some(DEADLINE));
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                    match tcp.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => break,
                    }
                }
                seen.push(head);
                match answer {
                    ProxyAnswer::Tunnel => tunnel(tcp, upstream),
                    ProxyAnswer::Says(bytes) => {
                        let _ = tcp.write_all(bytes);
                    }
                    ProxyAnswer::Silent => until_closed(&mut tcp),
                    ProxyAnswer::Trickles(bytes) => {
                        for byte in bytes {
                            if tcp.write_all(&[*byte]).is_err() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        until_closed(&mut tcp);
                    }
                    ProxyAnswer::LateHeaders => {
                        let _ = tcp.write_all(b"HTTP/1.0 200 OK\r\nX: y\r\n");
                        std::thread::sleep(Duration::from_millis(4500));
                        let _ = tcp.write_all(b"\r\nHTTP/1.0 200 OK\r\n\r\n");
                        until_closed(&mut tcp);
                    }
                    ProxyAnswer::LateThenSilent => {
                        std::thread::sleep(Duration::from_millis(1500));
                        let _ = tcp.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
                        until_closed(&mut tcp);
                    }
                }
            }
            seen
        });
        Self { port, done, seen }
    }

    /// The head of every request, once the clients have run.
    fn finish(self) -> Vec<Vec<u8>> {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        self.seen.join().expect("proxy")
    }
}

/// Reads `tcp` until the client closes it, or the deadline.
fn until_closed(tcp: &mut TcpStream) {
    let mut buffer = [0u8; 4096];
    while matches!(tcp.read(&mut buffer), Ok(n) if n > 0) {}
}

/// Answers `200` and carries bytes both ways between `client` and the
/// responder on `upstream` until each side ends, every read under the
/// deadline.
fn tunnel(mut client: TcpStream, upstream: u16) {
    let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)) else {
        return;
    };
    let _ = server.set_read_timeout(Some(DEADLINE));
    let _ = server.set_write_timeout(Some(DEADLINE));
    let _ = client.write_all(b"HTTP/1.1 200 Connection established\nVia: test\n\n");
    let (Ok(mut client_back), Ok(mut server_back)) = (client.try_clone(), server.try_clone())
    else {
        return;
    };
    let back = std::thread::spawn(move || {
        let _ = std::io::copy(&mut server_back, &mut client_back);
        let _ = client_back.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut client, &mut server);
    let _ = server.shutdown(std::net::Shutdown::Write);
    let _ = back.join();
}

/// oxi-ssl and each oracle posting to an `https` responder through a
/// proxy: the same `CONNECT` request, the same request and SNI inside the
/// tunnel, and the same lines and exit code whether the proxy opens the
/// tunnel (named by `-proxy` or `https_proxy`, or passed over by
/// `-no_proxy`), refuses it, answers what is not HTTP/1.x, sends a line
/// too short to be a status line, says nothing until `-timeout`, closes at
/// once, or is still sending headers at `-timeout`. Every process, connection and read runs under the deadline. A
/// flood of header lines is left out: the oracles' lines for one depend on
/// how its bytes arrive.
#[test]
fn https_through_a_proxy_matches_the_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle");
        return;
    }
    let response = std::fs::read(fixtures().join("responses/ca-no-nonce.der")).expect("fixture");
    // Each answer that opens no tunnel comes with a `-timeout`: the
    // oracles wait for ever for a status line from a proxy that sends none,
    // and skip a line shorter than 13 bytes before it.
    let refused = "-timeout 2";
    let scenarios: [(ProxyAnswer, &str, &str); 14] = [
        (ProxyAnswer::Tunnel, "-proxy", ""),
        (ProxyAnswer::Tunnel, "https_proxy", ""),
        (ProxyAnswer::Tunnel, "-proxy", "-no_proxy localhost"),
        (ProxyAnswer::Tunnel, "-proxy", "-timeout 5"),
        (
            ProxyAnswer::Says(b"HTTP/1.0 403 Forbidden\r\n\r\n"),
            "-proxy",
            refused,
        ),
        (
            ProxyAnswer::Says(b"ab\r\nHTTP/1.0 403 Forbidden\r\n\r\n"),
            "-proxy",
            refused,
        ),
        (
            ProxyAnswer::Says(b"not HTTP at all\r\n\r\n"),
            "-proxy",
            refused,
        ),
        (
            ProxyAnswer::Says(b"garbage\r\n\r\n"),
            "-proxy",
            "-timeout 1",
        ),
        (
            ProxyAnswer::Says(b"HTTP/2 200 OK\r\n\r\n"),
            "-proxy",
            refused,
        ),
        (ProxyAnswer::Says(b"HTTP/1.0 407 Auth"), "-proxy", refused),
        (ProxyAnswer::Says(b"HTTP/1.0 200 OK\r\n"), "-proxy", refused),
        (ProxyAnswer::Silent, "-proxy", "-timeout 1"),
        (ProxyAnswer::Says(b""), "-proxy", "-timeout 1"),
        // Headers still coming at the deadline fail there, with no fresh
        // `-timeout` for a handshake that would read the late bytes.
        (ProxyAnswer::LateHeaders, "-proxy", "-timeout 3"),
    ];
    let mut failures = Vec::new();
    for oracle in &oracles {
        let mut sides = Vec::new();
        for program in [&oracle.path, &oxi_ssl().to_path_buf()] {
            let responder = TlsResponder::start(4, response.clone());
            let responder_port = responder.port;
            let mut outputs = Vec::new();
            let mut heads = Vec::new();
            for (answer, route, extra) in scenarios {
                let proxy = ConnectProxy::start(answer, responder.port);
                let at = format!("127.0.0.1:{}", proxy.port);
                let mut args = words(&format!(
                    "-issuer certs/ca.pem -serial 16 -no_nonce -CAfile certs/ca.pem {extra}"
                ));
                args.extend([
                    "-url".to_string(),
                    format!("https://localhost:{}/path", responder.port),
                ]);
                let env: Vec<(&str, &str)> = if route == "https_proxy" {
                    vec![("https_proxy", at.as_str())]
                } else {
                    args.extend(["-proxy".to_string(), at.clone()]);
                    Vec::new()
                };
                let output = run_with(program, &args, &env);
                outputs.push(format!(
                    "{answer:?} {route} {extra}: exit {:?}\n{}{}",
                    output.status.code(),
                    clean(&output.stdout, true, true),
                    clean(&output.stderr, true, true)
                ));
                for head in proxy.finish() {
                    heads.push(
                        String::from_utf8_lossy(&head)
                            .replace(&format!(":{}", responder.port), ":PORT"),
                    );
                }
            }
            // 3.5.10 sends no SNI; 4.1.1, the parity target, names the host.
            let named = oracle.at_least(4, 1);
            let seen: Vec<(Option<String>, String)> = responder
                .finish()
                .into_iter()
                .map(|(name, request)| {
                    (
                        name.filter(|_| named),
                        String::from_utf8_lossy(&request)
                            .replace(&format!(":{}", responder_port), ":PORT"),
                    )
                })
                .collect();
            sides.push((outputs, heads, seen));
        }
        if sides[0] != sides[1] {
            failures.push(format!(
                "{}:\n{:#?}\n{:#?}",
                oracle.version, sides[0], sides[1]
            ));
        }
        eprintln!(
            "{}: https through a proxy: {} scenarios, {} CONNECT requests compared",
            oracle.version,
            scenarios.len(),
            sides[0].1.len()
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `s_client -proxy` through the same proxy, for each answer that opens
/// no tunnel, and one that opens it and closes: oxi-ssl and each oracle
/// send the same `CONNECT`, with credentials only for `-proxy_user`, end
/// alike, say the same on stderr and count the same bytes read; against
/// 4.1, the parity target, stdout is the same too, but for the tunnel
/// that opened, where the bytes written count the TLS library's
/// ClientHello, which is not the oracle's. The status line is
/// the first line of 13 bytes or more, as for the OCSP client, whether the
/// answer comes at once or a byte at a time. A proxy that ends the stream
/// with no status line, after short lines or none, leaves both oracles
/// waiting for ever, as `s_client` has no timeout; oxi-ssl says `HTTP
/// CONNECT timed out` at once, as the OCSP client's oracle does at its
/// `-timeout`, which is checked on oxi-ssl alone.
#[test]
fn s_client_reads_the_connect_answer_as_the_oracles_do() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle");
        return;
    }
    let credentials = ["-proxy_user", "alice", "-proxy_pass", "pass:s3cret"];
    let scenarios: [(ProxyAnswer, &[&str]); 10] = [
        (ProxyAnswer::Says(b"HTTP/1.0 403 Forbidden\r\n\r\n"), &[]),
        (
            ProxyAnswer::Says(b"HTTP/1.0 403 Forbidden\r\n\r\n"),
            &credentials,
        ),
        (
            ProxyAnswer::Says(b"ab\r\nHTTP/1.0 403 Forbidden\r\n\r\n"),
            &[],
        ),
        (
            ProxyAnswer::Says(b"xxxxxxxxxx\r\nHTTP/1.0 403 Forbidden\r\n\r\n"),
            &[],
        ),
        (
            ProxyAnswer::Says(b"xxxxxxxxxxx\r\nHTTP/1.0 403 Forbidden\r\n\r\n"),
            &[],
        ),
        (ProxyAnswer::Says(b"not HTTP at all\r\n\r\n"), &[]),
        (ProxyAnswer::Says(b"HTTP/2 200 OK\r\n\r\n"), &[]),
        (ProxyAnswer::Says(b"HTTP/1.0 407 Auth"), &[]),
        (ProxyAnswer::Says(b"HTTP/1.0 200 OK\r\n"), &[]),
        (
            ProxyAnswer::Trickles(b"ab\nHTTP/1.0 403 Forbidden\r\n\r\n"),
            &[],
        ),
    ];
    let s_client = |program: &Path, port: u16, extra: &[&str]| -> Shown {
        let mut command = Command::new(program);
        command
            .args(["s_client", "-connect", "localhost:4433", "-proxy"])
            .arg(format!("127.0.0.1:{port}"))
            .args(extra)
            .current_dir(fixtures())
            .env("OPENSSL_CONF", "/dev/null")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawns");
        let stdout = drain(child.stdout.take().expect("stdout"));
        let stderr = drain(child.stderr.take().expect("stderr"));
        let status = wait(&mut child);
        (
            status.code(),
            clean(&stdout.join().unwrap_or_default(), false, false),
            clean(&stderr.join().unwrap_or_default(), false, false),
        )
    };
    let mut failures = Vec::new();
    for oracle in &oracles {
        for (answer, extra) in scenarios {
            let opens =
                matches!(answer, ProxyAnswer::Says(said) if said.starts_with(b"HTTP/1.0 200"));
            let whole = oracle.at_least(4, 1) && !opens;
            let mut sides = Vec::new();
            for program in [&oracle.path, &oxi_ssl().to_path_buf()] {
                let proxy = ConnectProxy::start(answer, 1);
                let (code, stdout, stderr) = s_client(program, proxy.port, extra);
                let read = stdout
                    .lines()
                    .find_map(|line| line.strip_prefix("SSL handshake has read "))
                    .and_then(|rest| rest.split(' ').next())
                    .map(str::to_string);
                let stdout = if whole { stdout } else { String::new() };
                sides.push((code, read, stdout, stderr, proxy.finish()));
            }
            if sides[0] != sides[1] {
                failures.push(format!(
                    "{} {answer:?} {extra:?}:\n{:#?}\n{:#?}",
                    oracle.version, sides[0], sides[1]
                ));
            }
        }
        eprintln!(
            "{}: s_client through a proxy: {} answers compared",
            oracle.version,
            scenarios.len()
        );
    }
    for answer in [
        ProxyAnswer::Says(b"garbage\r\n\r\n"),
        ProxyAnswer::Says(b""),
    ] {
        let proxy = ConnectProxy::start(answer, 1);
        let (code, _, stderr) = s_client(oxi_ssl(), proxy.port, &[]);
        let _ = proxy.finish();
        if code != Some(1) || !stderr.ends_with("s_client: HTTP CONNECT timed out\n") {
            failures.push(format!("oxi-ssl {answer:?}: {code:?} {stderr:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// What a run showed: its exit code, and its stdout and stderr cleaned.
type Shown = (Option<i32>, String, String);

/// `-timeout` bounds opening the tunnel and then, from when it opens, the
/// handshake and the exchange in it, as both oracles bound them: a proxy
/// that opens the tunnel after 1.5 seconds and then passes nothing on
/// fails a client with `-timeout 2` after no less than 3.5 seconds, with
/// the oracle's lines. Only a lower bound is checked, which load cannot
/// break.
#[test]
fn a_tunnel_and_what_runs_in_it_each_get_the_timeout() {
    let args =
        words("-issuer certs/ca.pem -serial 16 -no_nonce -timeout 2 -url https://localhost:1/");
    let mut runs: Vec<(String, Shown, Duration)> = Vec::new();
    let programs = oracles()
        .into_iter()
        .map(|oracle| (oracle.version, oracle.path))
        .chain([("oxi-ssl".to_string(), oxi_ssl().to_path_buf())]);
    for (name, program) in programs {
        let proxy = ConnectProxy::start(ProxyAnswer::LateThenSilent, 1);
        let mut args = args.clone();
        args.extend(["-proxy".to_string(), format!("127.0.0.1:{}", proxy.port)]);
        let started = Instant::now();
        let output = run(&program, &args);
        let took = started.elapsed();
        let _ = proxy.finish();
        let shown = (
            output.status.code(),
            clean(&output.stdout, true, true),
            clean(&output.stderr, true, true),
        );
        runs.push((name, shown, took));
    }
    for (name, shown, took) in &runs {
        assert_eq!(
            shown,
            &(
                Some(1),
                String::new(),
                "Error querying OCSP responder\n".to_string()
            ),
            "{name}"
        );
        assert!(took >= &Duration::from_millis(3400), "{name} took {took:?}");
    }
}

/// An `https` responder that answers in plain HTTP: oxi-ssl and each
/// oracle say "The server does not support (a suitable version of) TLS"
/// before "Error querying OCSP responder", exit 1.
#[test]
fn a_responder_that_does_not_speak_tls_is_named() {
    let (port, done, server) = plain_http_server();
    let args = words(&format!(
        "-issuer certs/ca.pem -serial 16 -no_nonce -url https://127.0.0.1:{port}/"
    ));
    let shown = |output: &Output| {
        (
            output.status.code(),
            clean(&output.stdout, true, true),
            clean(&output.stderr, true, true),
        )
    };
    let ours = shown(&run(oxi_ssl(), &args));
    let theirs: Vec<_> = oracles()
        .iter()
        .map(|oracle| (oracle.version.clone(), shown(&run(&oracle.path, &args))))
        .collect();
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    server.join().expect("server");
    assert_eq!(
        ours,
        (
            Some(1),
            String::new(),
            "The server does not support (a suitable version of) TLS\nError querying OCSP responder\n"
                .to_string()
        )
    );
    for (version, theirs) in theirs {
        assert_eq!(theirs, ours, "{version}");
    }
}

/// oxi-ssl and each oracle posting to a TLS responder: the same request,
/// the same SNI as 4.1.1 (the host when it is a name, none for an
/// address; 3.5.10 sends none), and the same output, the responder's certificate trusted by neither, as neither
/// checks it; `http_proxy` alone sends an `https` request through no
/// proxy; and a responder that is not there fails alike.
#[test]
fn https_requests_match_the_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle");
        return;
    }
    let response = std::fs::read(fixtures().join("responses/ca-no-nonce.der")).expect("fixture");
    // The proxy is a port nothing listens on, for a host `no_proxy` does
    // not name.
    let http_proxy: Env = &[("http_proxy", "http://127.0.0.1:1")];
    let clients: [(&str, &str, Env); 5] = [
        (
            "127.0.0.1",
            "-issuer certs/ca.pem -serial 16 -no_nonce -CAfile certs/ca.pem",
            &[],
        ),
        (
            "localhost",
            "-issuer certs/ca.pem -serial 16 -no_nonce -CAfile certs/ca.pem -resp_text",
            &[],
        ),
        (
            "127.0.0.1",
            "-issuer certs/ca.pem -serial 17 -no_nonce -noverify -header X-A=b",
            &[],
        ),
        (
            "127.0.0.1",
            "-issuer certs/ca.pem -serial 16 -no_nonce",
            &[],
        ),
        (
            "localhost",
            "-issuer certs/ca.pem -serial 16 -no_nonce -CAfile certs/ca.pem",
            http_proxy,
        ),
    ];
    let mut failures = Vec::new();
    for oracle in &oracles {
        let mut sides = Vec::new();
        for program in [&oracle.path, &oxi_ssl().to_path_buf()] {
            let responder = TlsResponder::start(clients.len(), response.clone());
            let mut outputs = Vec::new();
            for (host, options, env) in clients {
                let mut args = words(options);
                args.extend([
                    "-url".to_string(),
                    format!("https://{host}:{}/path", responder.port),
                ]);
                let output = run_with(program, &args, env);
                outputs.push(format!(
                    "exit {:?}\n{}{}",
                    output.status.code(),
                    clean(&output.stdout, true, true),
                    clean(&output.stderr, true, true)
                ));
            }
            let port = format!(":{}", responder.port);
            let seen = responder.finish();
            // 3.5.10 sends no SNI; 4.1.1, the parity target, names the host.
            let named = oracle.at_least(4, 1);
            let seen: Vec<(Option<String>, String)> = seen
                .into_iter()
                .map(|(name, request)| {
                    (
                        name.filter(|_| named),
                        String::from_utf8_lossy(&request).replace(&port, ":PORT"),
                    )
                })
                .collect();
            sides.push((outputs, seen));
        }
        if sides[0] != sides[1] {
            failures.push(format!(
                "{}:\n{:#?}\n{:#?}",
                oracle.version, sides[0], sides[1]
            ));
        }
        let absent = words("-issuer certs/ca.pem -serial 16 -url https://127.0.0.1:1/");
        let (theirs, ours) = (run(&oracle.path, &absent), run(oxi_ssl(), &absent));
        let shown = |output: &Output| {
            (
                output.status.code(),
                clean(&output.stdout, true, true),
                clean(&output.stderr, true, true),
            )
        };
        if shown(&theirs) != shown(&ours) {
            failures.push(format!("{}: no responder", oracle.version));
        }
        eprintln!(
            "{}: https: {} clients compared",
            oracle.version,
            clients.len()
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
