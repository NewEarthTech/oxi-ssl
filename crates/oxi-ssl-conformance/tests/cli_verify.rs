//! Differential tests of the `oxi-ssl verify` command against the
//! `openssl` oracles: every run of the path-validation fixtures
//! (`vectors/oracle/4.1.1/x509-path/`) and a sample of x509-limbo chains go
//! and every revocation run of the CRL fixtures (`x509-crl/`) go
//! through `oxi-ssl verify` and each oracle on the same files, and must
//! give the same exit status, stdout, and stderr (the oracle's error-stack
//! lines dropped, which oxi-ssl does not print) wherever the oracles agree
//! with each other. Every run where oxi-ssl differs from agreeing oracles
//! must be in [`DIFFERENCES`] with the rule behind oxi-ssl's answer
//! (docs/research/cli-verify.md), and every entry there must still differ.
//!
//! Each fixture run goes through in three variants, as `x509_report.rs`
//! runs them: as recorded with `-show_chain`, so a chain that verifies
//! prints its names and origins; every certificate expired (2100-01-01),
//! so a later error follows any error `verify` goes on past; and an
//! unmet `-explicit_policy -policy 1.2.3.999` with `-policy_print`, so the
//! policy lines follow too. Runs with options oxi-ssl does not take are
//! counted and skipped. Under `--nocapture` the test prints the agreement
//! table and every difference.
//!
//! The binary is built as in cli_dgst.rs: `CARGO_BIN_EXE_oxi-ssl` exists
//! only for tests of the package that owns it.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;

use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::{self, Record, vectors_dir};
use oxi_ssl_conformance::{Oracle, oracles};

const THREADS: usize = 4;

/// One limbo case in this many is run.
const LIMBO_STRIDE: usize = 20;

/// Options `oxi-ssl verify` does not take, with why.
const UNSUPPORTED: [(&str, &str); 1] = [("-x509_strict", "no strict mode in the X.509 library")];

/// Runs where oxi-ssl prints otherwise than both oracles: the run's label
/// (a fixture case, with `#expired` or `#policy` for a variant, or a limbo
/// id), matched exactly or, ending in `*`, as a prefix; a word the run's
/// arguments hold (empty for any); and the rule. A run is labelled
/// `CASE` for its first variant, so `CASE*` takes all three.
///
/// All but [`CRL_PATH_LINES`] and `leaf-anchor-issuer-clean`'s
/// `(untrusted)` mark are the library's: in each, `verify_report`
/// gives another verdict, another sequence of errors, or other policy sets
/// than OpenSSL, and the command prints what the report says, as it does
/// wherever the two agree.
const DIFFERENCES: &[(&str, &str, &str)] = &[
    ("pqku/*", "", PQ_KEY_USAGE),
    ("level/p224-*", "", P224),
    ("level/p192-int*", "", P224),
    ("policy/all-p1*", "", POLICY_START),
    ("policy/require-explicit", "", POLICY_START),
    ("policy/require-explicit#expired", "", POLICY_START),
    ("policy/mapping*", "", POLICY_START),
    ("policy/any-policy-int*", "", POLICY_START),
    ("policy/root-none*", "", POLICY_START),
    ("policy/root-other*", "", POLICY_START),
    ("policy/require-explicit-leaf-none*", "", POLICY_ALWAYS),
    ("review/pol-anymap*", "", POLICY_ALWAYS),
    ("review/explicit-decrement*", "", POLICY_ALWAYS),
    ("path/cross-one-expired", "", BACKTRACKING),
    ("hostile/tangle-6*", "", BACKTRACKING),
    ("bettertls::pathbuilding::*", "", BACKTRACKING),
    (
        "hostile/loop-ab*",
        "",
        "RFC 4158 loop detection: a path never repeats a subject and key, so the A and B loop ends at the first certificate that would repeat the leaf's; OpenSSL follows distinct certificates of the loop until they or the depth run out",
    ),
    (
        "host/wildcard-partial-*",
        "",
        "RFC 9525 6.3: a wildcard is only the whole leftmost label",
    ),
    (
        "host/wildcard-leftmost*",
        "-verify_hostname .example.com",
        "RFC 9525 6.1: a reference identifier is a DNS domain name, so the X.509 library refuses .example.com and the command exits 1 with no message, as the oracles do for a name they refuse; OpenSSL reads a leading dot as any name below it",
    ),
    ("nc/ipv4-excluded-int-v4-mapped*", "", V4_MAPPED),
    ("nc/ipv4-excluded-root-v4-mapped*", "", V4_MAPPED),
    ("review/v4mapped-excluded*", "", V4_MAPPED),
    (
        "review/uri-trailing-dot*",
        "",
        "RFC 5280 4.2.1.10: a URI constraint applies to the host as a domain name, and a final dot names the same host (RFC 1034 3.1); both oracles compare the text",
    ),
    (
        "review/email-trailing-dot*",
        "",
        "RFC 5280 4.2.1.10: an email constraint compares the domain as a host name, and a final dot names the same host (RFC 1034 3.1); both oracles compare the text",
    ),
    (
        "review/uri-ip-literal*",
        "",
        "RFC 5280 4.2.1.10: a URI whose host is an IP literal cannot be checked against a URI constraint (53); both oracles report it outside the subtree (47)",
    ),
    (
        "review/int-eku-any*",
        "",
        "RFC 5280 4.2.1.12: anyExtendedKeyUsage in a CA's extendedKeyUsage allows every purpose; both oracles refuse a CA whose usages are anyExtendedKeyUsage and others than the purpose's",
    ),
    (
        "review/ns-trailing*",
        "",
        "RFC 5280 4.2 and X.690 10: an extension value is one DER value, so a Netscape certificate type with an octet after its BIT STRING is malformed and the certificate does not chain (20); both oracles read the BIT STRING and ignore the octet",
    ),
    (
        "errors/duplicate-subject-alt-name*",
        "",
        "RFC 5280 4.2: a certificate MUST NOT include an extension twice, so the X.509 library refuses to read it and the command says it cannot decode the file; both oracles read it and find no issuer (20)",
    ),
    (
        "revocation/issuer/alternate-key-unvalidated",
        "",
        CRL_PATH_LINES,
    ),
    ("revocation/path/first-54-crl-path", "", CRL_PATH_LINES),
    (
        "revocation/indirect/malformed",
        "",
        UNDECODABLE_CERTIFICATE_ISSUER,
    ),
    (
        "revocation/indirect/newer-ci-undecodable",
        "",
        UNDECODABLE_CERTIFICATE_ISSUER,
    ),
    (
        "revocation/issuer/leaf-anchor-issuer-clean",
        "-partial_chain",
        "with -partial_chain a target the trust store holds is the trust anchor and the chain built on above it is marked (untrusted) nowhere, as both oracles print it and ChainCertificate::untrusted says; the command marks its issuer from -untrusted by origin instead, the command's own difference",
    ),
    (
        "revocation/capath-hash/crl-issuer-only-in-capath",
        "",
        CRL_ISSUER_IN_CAPATH,
    ),
    (
        "revocation/capath/revoking-then-undecodable-block-in-one-file",
        "",
        UNREADABLE_CAPATH_CRL,
    ),
    (
        "revocation/capath/clean-then-undecodable",
        "",
        UNREADABLE_CAPATH_CRL,
    ),
    (
        "revocation/capath/undecodable-then-revoking",
        "",
        UNREADABLE_CAPATH_CRL,
    ),
    (
        "revocation/capath/der-clean-then-null-params-both-clean",
        "",
        "RFC 8410 section 3: an Ed25519 AlgorithmIdentifier has no parameters, so the X.509 library reads one with NULL parameters as an unknown algorithm and fails the CRL's signature (8); both oracles verify it whatever its parameters when the identifiers in and outside the TBSCertList match",
    ),
    (
        "bettertls::nameconstraints::*",
        "",
        "RFC 5280 4.2.1.6: an iPAddress in a subjectAltName is 4 or 16 octets, so a 23-octet one breaks the profile (41) before the host name is compared; both oracles skip it and report the host mismatch (62)",
    ),
];

const CRL_ISSUER_IN_CAPATH: &str = "RFC 5280 section 6.3.3 (f): X, the indirect CRL's issuer off the path, is in the trust store under its own name hash, so its own path is validated, and it ends at XR, another trust anchor (54); both oracles do not look X up in the hashed directory and find no CRL to use (3). Both refuse; the verify command reads X's file, as the lookup of an -extended_crl CRL's issuer can reach it";
const CRL_PATH_LINES: &str = "OpenSSL validates a CRL issuer's own path through the verify callback, so verify prints that path's errors, each error line prefixed [CRL path], before the 54; the X.509 library's report gives the same errors (VerifyReport::crl_paths), but the command prints only the 54, the one difference that is the command's";
const UNDECODABLE_CERTIFICATE_ISSUER: &str = "RFC 5280 5.3: a certificateIssuer entry extension that does not decode leaves the entry's issuer unknown, so the indirect CRL is unusable and the X.509 library refuses it (36), ranked where both oracles rank it so an older CRL never stands in for it; both oracles let that entry belong to no issuer and use the CRL";
const UNREADABLE_CAPATH_CRL: &str = "a -CApath CRL file that does not read might hold the CRL that revokes, so the X.509 library uses no CRL for its issuer (3); both oracles use the blocks before the one that does not decode and go on to the next file";
const PQ_KEY_USAGE: &str = "RFC 9881 section 5, RFC 9909 section 6 and RFC 9935 section 5: an ML-DSA or SLH-DSA key only signs and an ML-KEM key only enciphers keys, so this keyUsage is inconsistent (41); both oracles accept it";
const P224: &str = "P-224 and P-192: oxi-ssl-pkey has P-256, P-384 and P-521 only, so a CA key on another curve does not decode (6)";
const POLICY_START: &str = "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set";
const POLICY_ALWAYS: &str = "RFC 5280 6.1.1 (c) and 6.1.4: oxi-ssl always processes policies from anyPolicy, so a mapping to anyPolicy (42) or a requireExplicitPolicy (43) fails without a policy option; OpenSSL processes policies only under one";
const BACKTRACKING: &str = "RFC 4158 and RFC 5280 6.1: when the path through one issuer fails, path building tries the others; OpenSSL keeps the first issuer it finds";
const V4_MAPPED: &str = "RFC 5280 4.2.1.10 and RFC 4291 2.5.5.2: an IPv4-mapped IPv6 address names the IPv4 host, so an excluded IPv4 subtree that holds it excludes it (48); both oracles compare it as IPv6 only";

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

/// What one run printed: its exit status, its stdout, and its stderr
/// without the oracle's error-stack lines.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Printed {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Printed {
    fn show(&self) -> String {
        format!(
            "exit {:?} | out: {} | err: {}",
            self.status,
            self.stdout.replace('\n', "|"),
            self.stderr.replace('\n', "|")
        )
    }
}

fn is_stack_line(line: &str) -> bool {
    line.split_once(":error:").is_some_and(|(thread, _)| {
        !thread.is_empty() && thread.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// Runs `verify ARGS` in `dir` with stdin empty, as the oracles run with
/// no configuration file.
fn verify(binary: &Path, dir: &Path, args: &[String]) -> Printed {
    run(binary, "verify", dir, args)
}

/// Runs `COMMAND ARGS` in `dir` with stdin empty, as the oracles run with
/// no configuration file.
fn run(binary: &Path, command: &str, dir: &Path, args: &[String]) -> Printed {
    let output = Command::new(binary)
        .arg(command)
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .stdin(Stdio::null())
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    let stderr = String::from_utf8_lossy(&output.stderr);
    Printed {
        status: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: stderr
            .split_inclusive('\n')
            .filter(|line| !is_stack_line(line))
            .collect(),
    }
}

/// Where a run comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    Fixture,
    Expired,
    Policy,
    Revocation,
    Limbo,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Self::Fixture => "fixtures, as recorded, -show_chain",
            Self::Expired => "fixtures, all expired",
            Self::Policy => "fixtures, unmet -explicit_policy, -policy_print",
            Self::Revocation => "CRL fixtures, as recorded, -show_chain",
            Self::Limbo => "x509-limbo, one case in 20",
        }
    }
}

/// One `verify` command line and the folder it runs in.
struct Run {
    source: Source,
    label: String,
    dir: PathBuf,
    args: Vec<String>,
}

/// The runs of a fixture folder's `verdicts.tsv`, once for each variant
/// given, the variant's options put before the targets.
fn verdict_runs(folder: &str, variants: &[(Source, &str, &[&str])]) -> Vec<Run> {
    let root = vectors_dir().join("oracle/4.1.1").join(folder);
    let path = root.join("verdicts.tsv");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let mut runs = Vec::new();
    for &(source, suffix, extra) in variants {
        for line in text.lines() {
            let mut fields = line.split('\t');
            let (Some(case), Some(args)) = (fields.next(), fields.next()) else {
                panic!("{}: {line}", path.display());
            };
            let mut args: Vec<String> = args.split(' ').map(str::to_string).collect();
            let at = targets_start(&args);
            args.splice(at..at, extra.iter().map(|arg| (*arg).to_string()));
            runs.push(Run {
                source,
                label: format!("{case}{suffix}"),
                dir: root.join(case),
                args,
            });
        }
    }
    runs
}

/// The path-validation fixture runs in their three variants, and the CRL
/// fixture runs as recorded.
fn fixture_runs() -> Vec<Run> {
    let variants: [(Source, &str, &[&str]); 3] = [
        (Source::Fixture, "", &["-show_chain"]),
        (Source::Expired, "#expired", &["-attime", "4102444800"]),
        (
            Source::Policy,
            "#policy",
            &["-explicit_policy", "-policy", "1.2.3.999", "-policy_print"],
        ),
    ];
    let mut runs = verdict_runs("x509-path", &variants);
    runs.extend(verdict_runs(
        "x509-crl",
        &[(Source::Revocation, "", &["-show_chain"])],
    ));
    runs
}

/// Where the target files start: after the last option and its value.
fn targets_start(args: &[String]) -> usize {
    const VALUED: [&str; 15] = [
        "-CRLfile",
        "-CAfile",
        "-trusted",
        "-CApath",
        "-CAstore",
        "-untrusted",
        "-attime",
        "-purpose",
        "-verify_depth",
        "-policy",
        "-verify_hostname",
        "-verify_ip",
        "-verify_email",
        "-auth_level",
        "-nameopt",
    ];
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        if VALUED.contains(&arg.as_str()) {
            index += 2;
        } else if arg.starts_with('-') {
            index += 1;
        } else {
            break;
        }
    }
    index
}

/// One limbo case in [`LIMBO_STRIDE`], written to a folder of its own as
/// `x509_path_limbo.rs` writes it, with the options it gives the oracles.
fn limbo_runs() -> Vec<Run> {
    let certs = kat::load("x509-limbo/certs.kat").unwrap_or_else(|err| panic!("{err}"));
    let ders: Vec<Vec<u8>> = certs
        .iter()
        .map(|record| record.bytes("der").unwrap_or_default())
        .collect();
    let cases = kat::load("x509-limbo/cases.kat").unwrap_or_else(|err| panic!("{err}"));
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-verify-limbo");
    cases
        .iter()
        .step_by(LIMBO_STRIDE)
        .map(|record| {
            let id = record.get("id").unwrap_or_default().to_string();
            let dir = scratch.join(id.replace("::", "__"));
            fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
            let list = |key: &str| -> Vec<&[u8]> {
                record
                    .get(key)
                    .map(|value| {
                        value
                            .split(',')
                            .filter_map(|index| index.parse::<usize>().ok())
                            .filter_map(|index| ders.get(index).map(Vec::as_slice))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let (trusted, untrusted, peer) = (list("trusted"), list("untrusted"), list("peer"));
            for (name, certs) in [
                ("trusted.pem", &trusted),
                ("untrusted.pem", &untrusted),
                ("peer.pem", &peer),
            ] {
                let text: String = certs.iter().map(|der| pem(der)).collect();
                fs::write(dir.join(name), text).unwrap_or_else(|err| panic!("{name}: {err}"));
            }
            let args = limbo_args(record, &trusted, !untrusted.is_empty());
            Run {
                source: Source::Limbo,
                label: id,
                dir,
                args,
            }
        })
        .collect()
}

/// The arguments `x509_path_limbo.rs` gives the oracles for a case, with
/// `-show_chain`.
fn limbo_args(record: &Record, trusted: &[&[u8]], untrusted: bool) -> Vec<String> {
    let mut args: Vec<String> = vec!["-trusted".into(), "trusted.pem".into()];
    if untrusted {
        args.extend(["-untrusted".into(), "untrusted.pem".into()]);
    }
    if trusted.iter().any(|der| !self_issued(der)) {
        args.push("-partial_chain".into());
    }
    if let Some(time) = record.get("time").filter(|time| *time != "none") {
        args.extend(["-attime".into(), time.into()]);
    }
    let purpose = match record
        .get("eku")
        .and_then(|list| list.split(',').next_back())
    {
        Some("serverAuth") => "sslserver",
        Some("clientAuth") => "sslclient",
        Some("codeSigning") => "codesign",
        Some("emailProtection") => "smimesign",
        Some("timeStamping") => "timestampsign",
        Some("OCSPSigning") => "ocsphelper",
        Some("anyExtendedKeyUsage") => "any",
        _ if record.get("kind") == Some("CLIENT") => "sslclient",
        _ => "sslserver",
    };
    args.extend(["-purpose".into(), purpose.into()]);
    let names: Vec<&str> = match record.get("kind") {
        Some("CLIENT") => record
            .get("peer_names")
            .map(|list| list.split(',').collect())
            .unwrap_or_default(),
        _ => record.get("peer_name").into_iter().collect(),
    };
    for name in names {
        let (option, value) = match name.split_once(':') {
            Some(("DNS", value)) => ("-verify_hostname", value),
            Some(("IP", value)) => ("-verify_ip", value),
            Some(("RFC822", value)) => ("-verify_email", value),
            _ => panic!("peer name {name}"),
        };
        args.extend([option.into(), value.into()]);
    }
    if let Some(depth) = record.get("max_depth") {
        args.extend(["-verify_depth".into(), depth.into()]);
    }
    args.extend(["-show_chain".into(), "--".into(), "peer.pem".into()]);
    args
}

/// `der` as a PEM CERTIFICATE block.
fn pem(der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in der.chunks(48) {
        for group in line.chunks(3) {
            let byte = |i: usize| u32::from(group.get(i).copied().unwrap_or(0));
            let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
            for position in 0..4 {
                if position <= group.len() {
                    let sextet = (bits >> (18 - 6 * position)) & 0x3f;
                    text.push(char::from(ALPHABET[sextet as usize]));
                } else {
                    text.push('=');
                }
            }
        }
        text.push('\n');
    }
    text.push_str("-----END CERTIFICATE-----\n");
    text
}

/// One DER element of `input`: its tag, its contents, and what follows.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let (bytes, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
        let length = bytes
            .iter()
            .fold(0usize, |length, &byte| length << 8 | usize::from(byte));
        (length, rest)
    };
    let (contents, rest) = rest.split_at_checked(length)?;
    Some((tag, contents, rest))
}

/// Whether a certificate's issuer and subject Names are the same octets.
fn self_issued(der: &[u8]) -> bool {
    let names = || {
        let (_, certificate, _) = element(der)?;
        let (_, tbs, _) = element(certificate)?;
        let (tag, _, mut rest) = element(tbs)?;
        if tag == 0xa0 {
            (_, _, rest) = element(rest)?;
        }
        let (_, _, rest) = element(rest)?;
        let (_, issuer, rest) = element(rest)?;
        let (_, _, rest) = element(rest)?;
        let (_, subject, _) = element(rest)?;
        Some(issuer == subject)
    };
    names().unwrap_or(false)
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

/// The entry of [`DIFFERENCES`] that covers a run, by its index.
fn explain(run: &Run) -> Option<usize> {
    let joined = run.args.join(" ");
    DIFFERENCES.iter().position(|(label, word, _)| {
        let named = match label.strip_suffix('*') {
            Some(prefix) => run.label.starts_with(prefix),
            None => run.label == *label,
        };
        named && (word.is_empty() || joined.contains(word))
    })
}

/// How one run came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Skipped,
    Agree,
    Explained,
    Unexplained,
    /// The oracles print differently; whether oxi-ssl prints as 4.1.1.
    OraclesDiffer {
        as_parity_target: bool,
    },
}

#[derive(Default)]
struct Row {
    runs: usize,
    skipped: usize,
    agree: usize,
    explained: usize,
    unexplained: usize,
    oracles_differ: usize,
    as_parity_target: usize,
}

#[test]
fn verify_prints_as_the_oracles_do() {
    let oracles = oracles();
    if oracles.len() < 2 {
        eprintln!(
            "SKIP cli_verify: needs a 4.1 and a 3.x oracle in OXI_SSL_ORACLES, found {}",
            oracles.len()
        );
        return;
    }
    let parity: Vec<&Oracle> = oracles.iter().filter(|o| o.at_least(4, 1)).collect();
    let Some(&parity) = parity.first() else {
        eprintln!("SKIP cli_verify: no 4.1 oracle");
        return;
    };
    let binary = oxi_ssl();
    let mut runs = fixture_runs();
    runs.extend(limbo_runs());
    let outcomes = parallel(runs.len(), |index| {
        let run = &runs[index];
        if UNSUPPORTED
            .iter()
            .any(|(option, _)| run.args.iter().any(|arg| arg == option))
        {
            return (Outcome::Skipped, String::new());
        }
        let printed: Vec<(&Oracle, Printed)> = oracles
            .iter()
            .map(|oracle| (oracle, verify(&oracle.path, &run.dir, &run.args)))
            .collect();
        let ours = verify(binary, &run.dir, &run.args);
        let reference = &printed[0].1;
        if printed.iter().any(|(_, theirs)| theirs != reference) {
            let target = printed
                .iter()
                .find(|(oracle, _)| oracle.path == parity.path)
                .map(|(_, theirs)| theirs);
            let detail = match target {
                Some(theirs) if *theirs != ours => format!(
                    "{}\t{}\n    {}: {}\n    oxi-ssl: {}",
                    run.label,
                    run.args.join(" "),
                    release(parity),
                    theirs.show(),
                    ours.show()
                ),
                _ => String::new(),
            };
            return (
                Outcome::OraclesDiffer {
                    as_parity_target: target == Some(&ours),
                },
                detail,
            );
        }
        if ours == *reference {
            return (Outcome::Agree, String::new());
        }
        let detail = format!(
            "{}\t{}\n    oracles: {}\n    oxi-ssl: {}",
            run.label,
            run.args.join(" "),
            reference.show(),
            ours.show()
        );
        match explain(run) {
            Some(_) => (Outcome::Explained, detail),
            None => (Outcome::Unexplained, detail),
        }
    });
    let mut table: BTreeMap<Source, Row> = BTreeMap::new();
    let mut used = vec![false; DIFFERENCES.len()];
    let mut unexplained = Vec::new();
    for (run, (outcome, detail)) in runs.iter().zip(&outcomes) {
        let row = table.entry(run.source).or_default();
        row.runs += 1;
        match outcome {
            Outcome::Skipped => row.skipped += 1,
            Outcome::Agree => row.agree += 1,
            Outcome::Explained => {
                row.explained += 1;
                if let Some(entry) = explain(run) {
                    used[entry] = true;
                }
                println!("explained: {detail}");
            }
            Outcome::Unexplained => {
                row.unexplained += 1;
                unexplained.push(detail.clone());
            }
            Outcome::OraclesDiffer { as_parity_target } => {
                row.oracles_differ += 1;
                row.as_parity_target += usize::from(*as_parity_target);
                if !detail.is_empty() {
                    println!("oracles differ, oxi-ssl not as the parity target: {detail}");
                }
            }
        }
    }
    eprintln!(
        "| Runs | Total | Skipped | Oracles agree | oxi-ssl agrees | Differs, with its rule | Oracles differ | oxi-ssl as {} |",
        release(parity)
    );
    eprintln!("|---|---|---|---|---|---|---|---|");
    for (source, row) in &table {
        eprintln!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            source.name(),
            row.runs,
            row.skipped,
            row.agree + row.explained + row.unexplained,
            row.agree,
            row.explained,
            row.oracles_differ,
            row.as_parity_target
        );
    }
    for detail in &unexplained {
        println!("unexplained: {detail}");
    }
    let stale: Vec<&str> = DIFFERENCES
        .iter()
        .zip(&used)
        .filter(|(_, used)| !**used)
        .map(|((label, _, _), _)| *label)
        .collect();
    assert!(
        unexplained.is_empty(),
        "{} runs differ from both oracles without a rule",
        unexplained.len()
    );
    assert!(stale.is_empty(), "entries that no longer differ: {stale:?}");
}

/// `crl -verify` looks the CRL's issuer up in `-CApath` as both oracles
/// do, under its own name hash: X filed there verifies the CRL, and X
/// filed only in int's file is not found, the lookup opening X's hash
/// alone (`x509-crl/revocation/capath-hash/crl-verify-x*`).
#[test]
fn crl_verify_looks_the_issuer_up_as_the_oracles_do() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP cli_verify crl -verify: no oracle in OXI_SSL_ORACLES");
        return;
    }
    let binary = oxi_ssl();
    let args: Vec<String> = [
        "-in",
        "a.crl.pem",
        "-noout",
        "-verify",
        "-CApath",
        "capath",
        "-no-CAfile",
        "-no-CAstore",
    ]
    .map(String::from)
    .to_vec();
    for (case, verified) in [("crl-verify-x", true), ("crl-verify-x-misfiled", false)] {
        let dir = vectors_dir()
            .join("oracle/4.1.1/x509-crl/revocation/capath-hash")
            .join(case);
        let ours = run(binary, "crl", &dir, &args);
        assert_eq!(ours.status == Some(0), verified, "{case}: {}", ours.show());
        for oracle in &oracles {
            let theirs = run(&oracle.path, "crl", &dir, &args);
            assert_eq!(ours, theirs, "{case}: {}", release(oracle));
        }
    }
}
