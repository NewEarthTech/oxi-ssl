//! C2SP x509-limbo, the public path-validation suite, run live through each
//! `openssl verify` oracle from `oracles()`.
//!
//! `vectors/x509-limbo/` holds every limbo testcase outside the `crl`
//! namespace (`scripts/x509-limbo.py`). Each case becomes one `openssl
//! verify` run per oracle, with the options [`verify_args`] lists, and its
//! verdict is `OK` or the first `error N at D depth lookup: TEXT` line.
//! Under `--nocapture`, [`summarize`] prints one tab-separated line per case
//! (`id`, `expected`, one verdict per column) and each column's totals by
//! namespace. The test asserts how many cases each oracle ran, never how many
//! it got right.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use oxi_ssl::x509::{
    Certificate, Purpose, ReferenceIdentity, TrustStore, VerifyOptions, date_time_from_unix, verify,
};
use oxi_ssl_conformance::kat::{self, Record};
use oxi_ssl_conformance::{Oracle, oracles};

const CASES: &str = "x509-limbo/cases.kat";
const CERTS: &str = "x509-limbo/certs.kat";
const THREADS: usize = 4;

const FEATURES: &[&str] = &[
    "has-policy-constraints",
    "has-cert-policies",
    "no-cert-policies",
    "pedantic-public-suffix-wildcard",
    "name-constraint-dn",
    "pedantic-webpki-subscriber-key",
    "pedantic-webpki-eku",
    "pedantic-serial-number",
    "max-chain-depth",
    "pedantic-rfc5280",
    "rfc5280-incompatible-with-webpki",
    "denial-of-service",
    "has-crl",
    "has-mldsa",
];
const IMPORTANCE: &[&str] = &["undetermined", "low", "medium", "high", "critical"];
const KEY_USAGES: &[&str] = &[
    "digitalSignature",
    "contentCommitment",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Server,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Success,
    Failure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PeerName {
    Dns(String),
    Ip(String),
    Rfc822(String),
}

/// One limbo testcase with its certificates resolved to DER.
#[derive(Debug)]
struct Case {
    id: String,
    description: String,
    features: Vec<String>,
    conflicts_with: Vec<String>,
    importance: String,
    kind: Kind,
    time: Option<u64>,
    expected: Expected,
    peer_name: Option<PeerName>,
    peer_names: Vec<PeerName>,
    max_depth: Option<u32>,
    eku: Vec<String>,
    key_usage: Vec<String>,
    signature_algorithms: Vec<String>,
    trusted: Vec<Vec<u8>>,
    untrusted: Vec<Vec<u8>>,
    peer: Vec<u8>,
}

impl Case {
    fn namespace(&self) -> &str {
        self.id.split("::").next().unwrap_or(&self.id)
    }

    /// The peer names the validation checks: the schema gives SERVER
    /// validation one expected name and CLIENT validation a list.
    fn checked_names(&self) -> &[PeerName] {
        match self.kind {
            Kind::Server => self.peer_name.as_slice(),
            Kind::Client => &self.peer_names,
        }
    }
}

/// What a validator said about one case.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Ok,
    Error { code: u32, depth: u32, text: String },
    Refused(String),
}

impl Verdict {
    fn accepts(&self) -> bool {
        *self == Self::Ok
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("OK"),
            Self::Error { code, depth, text } => {
                write!(f, "error {code} at {depth} depth lookup: {text}")
            }
            Self::Refused(line) => write!(f, "refused: {line}"),
        }
    }
}

/// One verdict per case, from one validator.
struct Column {
    name: String,
    verdicts: Vec<Verdict>,
}

fn list(record: &Record, key: &str) -> Vec<String> {
    record
        .get(key)
        .map(|value| value.split(',').map(str::to_string).collect())
        .unwrap_or_default()
}

fn peer_name(text: &str) -> PeerName {
    match text.split_once(':') {
        Some(("DNS", value)) => PeerName::Dns(value.to_string()),
        Some(("IP", value)) => PeerName::Ip(value.to_string()),
        Some(("RFC822", value)) => PeerName::Rfc822(value.to_string()),
        _ => panic!("peer name {text}"),
    }
}

fn header_count(relative: &str, label: &str) -> usize {
    let path = kat::vectors_dir().join(relative);
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let prefix = format!("# {label}: ");
    text.lines()
        .find_map(|line| line.strip_prefix(&prefix)?.parse().ok())
        .unwrap_or_else(|| panic!("{relative}: no `{prefix}N` header line"))
}

fn load_cases() -> Vec<Case> {
    let certs = kat::load(CERTS).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(certs.len(), header_count(CERTS, "certificates"));
    let ders: Vec<Vec<u8>> = certs
        .iter()
        .enumerate()
        .map(|(position, record)| {
            assert_eq!(record.number("index"), u64::try_from(position).ok());
            record
                .bytes("der")
                .unwrap_or_else(|| panic!("{CERTS}:{}: der", record.line))
        })
        .collect();
    let cert = |text: &str| -> Vec<u8> {
        let index: usize = text.parse().unwrap_or_else(|_| panic!("index {text}"));
        ders.get(index)
            .unwrap_or_else(|| panic!("no certificate {index}"))
            .clone()
    };
    let records = kat::load(CASES).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(records.len(), header_count(CASES, "cases"));
    records
        .iter()
        .map(|record| {
            let field = |key: &str| {
                record
                    .get(key)
                    .unwrap_or_else(|| panic!("{CASES}:{}: no {key}", record.line))
            };
            Case {
                id: field("id").to_string(),
                description: field("description").to_string(),
                features: list(record, "features"),
                conflicts_with: list(record, "conflicts_with"),
                importance: field("importance").to_string(),
                kind: match field("kind") {
                    "SERVER" => Kind::Server,
                    "CLIENT" => Kind::Client,
                    other => panic!("kind {other}"),
                },
                time: match field("time") {
                    "none" => None,
                    seconds => Some(seconds.parse().unwrap_or_else(|_| panic!("time {seconds}"))),
                },
                expected: match field("expected") {
                    "SUCCESS" => Expected::Success,
                    "FAILURE" => Expected::Failure,
                    other => panic!("expected {other}"),
                },
                peer_name: record.get("peer_name").map(peer_name),
                peer_names: list(record, "peer_names")
                    .iter()
                    .map(|name| peer_name(name))
                    .collect(),
                max_depth: record.get("max_depth").map(|depth| {
                    depth
                        .parse()
                        .unwrap_or_else(|_| panic!("max_depth {depth}"))
                }),
                eku: list(record, "eku"),
                key_usage: list(record, "key_usage"),
                signature_algorithms: list(record, "signature_algorithms"),
                trusted: list(record, "trusted").iter().map(|i| cert(i)).collect(),
                untrusted: list(record, "untrusted").iter().map(|i| cert(i)).collect(),
                peer: cert(field("peer")),
            }
        })
        .collect()
}

/// Checks each case against limbo's schema: known feature, importance and
/// key-usage names, a mappable EKU, and `conflicts_with` naming cases that
/// exist.
fn check_schema(cases: &[Case]) {
    let ids: BTreeSet<&str> = cases.iter().map(|case| case.id.as_str()).collect();
    assert_eq!(ids.len(), cases.len(), "ids are unique");
    for case in cases {
        let id = &case.id;
        assert!(!case.description.is_empty(), "{id}: description");
        assert!(IMPORTANCE.contains(&case.importance.as_str()), "{id}");
        for feature in &case.features {
            assert!(FEATURES.contains(&feature.as_str()), "{id}: {feature}");
        }
        for usage in &case.key_usage {
            assert!(KEY_USAGES.contains(&usage.as_str()), "{id}: {usage}");
        }
        for eku in &case.eku {
            assert!(purpose(eku).is_some(), "{id}: {eku}");
        }
        for other in &case.conflicts_with {
            assert!(ids.contains(other.as_str()), "{id}: {other}");
        }
    }
}

/// The limbo constraints `openssl verify` has no option for.
fn unexpressed(case: &Case) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if !case.key_usage.is_empty() {
        missing.push("key_usage");
    }
    if !case.signature_algorithms.is_empty() {
        missing.push("signature_algorithms");
    }
    missing
}

fn purpose(eku: &str) -> Option<&'static str> {
    Some(match eku {
        "serverAuth" => "sslserver",
        "clientAuth" => "sslclient",
        "codeSigning" => "codesign",
        "emailProtection" => "smimesign",
        "timeStamping" => "timestampsign",
        "OCSPSigning" => "ocsphelper",
        "anyExtendedKeyUsage" => "any",
        _ => return None,
    })
}

/// The purpose a case validates for: its EKU when it names one, else
/// TLS server or client authentication by its validation kind, which is
/// what limbo's SERVER and CLIENT validations are.
fn case_purpose(case: &Case) -> &str {
    match case.eku.last() {
        Some(eku) => purpose(eku).unwrap_or(eku),
        None => match case.kind {
            Kind::Server => "sslserver",
            Kind::Client => "sslclient",
        },
    }
}

/// The `openssl verify` arguments that express `case`, run in the folder
/// [`write_pem_files`] filled.
fn verify_args(case: &Case) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["verify".into(), "-trusted".into(), "trusted.pem".into()];
    if !case.untrusted.is_empty() {
        args.extend(["-untrusted".into(), "untrusted.pem".into()]);
    }
    if case.trusted.iter().any(|der| !self_issued(der)) {
        args.push("-partial_chain".into());
    }
    if let Some(time) = case.time {
        args.extend(["-attime".into(), time.to_string().into()]);
    }
    args.extend(["-purpose".into(), case_purpose(case).into()]);
    for name in case.checked_names() {
        let (option, value) = match name {
            PeerName::Dns(value) => ("-verify_hostname", value),
            PeerName::Ip(value) => ("-verify_ip", value),
            PeerName::Rfc822(value) => ("-verify_email", value),
        };
        args.extend([option.into(), value.into()]);
    }
    if let Some(depth) = case.max_depth {
        args.extend(["-verify_depth".into(), depth.to_string().into()]);
    }
    args.extend(["--".into(), "peer.pem".into()]);
    args
}

fn write_pem_files(case: &Case, dir: &Path) {
    let files = [
        ("trusted.pem", case.trusted.as_slice()),
        ("untrusted.pem", case.untrusted.as_slice()),
        ("peer.pem", core::slice::from_ref(&case.peer)),
    ];
    for (name, certs) in files {
        if !certs.is_empty() {
            let text: String = certs.iter().map(|der| pem(der)).collect();
            let path = dir.join(name);
            fs::write(&path, text).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        }
    }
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

/// One DER element of `input`: its tag, its contents, and what follows it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let (bytes, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
        if bytes.is_empty() || bytes.len() > 4 {
            return None;
        }
        let length = bytes
            .iter()
            .fold(0usize, |length, &byte| length << 8 | usize::from(byte));
        (length, rest)
    };
    let (contents, rest) = rest.split_at_checked(length)?;
    Some((tag, contents, rest))
}

/// The contents of a certificate's issuer and subject Names.
fn issuer_and_subject(der: &[u8]) -> Option<(&[u8], &[u8])> {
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
    Some((issuer, subject))
}

fn self_issued(der: &[u8]) -> bool {
    issuer_and_subject(der).is_some_and(|(issuer, subject)| issuer == subject)
}

fn parse_error_line(line: &str) -> Option<Verdict> {
    let rest = line.strip_prefix("error ")?;
    let (code, rest) = rest.split_once(" at ")?;
    let (depth, text) = rest.split_once(" depth lookup:")?;
    Some(Verdict::Error {
        code: code.parse().ok()?,
        depth: depth.parse().ok()?,
        text: text.trim().to_string(),
    })
}

fn scratch_dir(oracle: &Oracle, case: &Case) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("x509-limbo")
        .join(format!("{major}.{minor}.{patch}"))
        .join(case.id.replace("::", "__"))
}

/// Runs `case` through `oracle` and reads its verdict.
fn oracle_verdict(oracle: &Oracle, case: &Case) -> Verdict {
    let dir = scratch_dir(oracle, case);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    write_pem_files(case, &dir);
    let output = oracle
        .command()
        .args(verify_args(case))
        .current_dir(&dir)
        .env("OPENSSL_CONF", "/dev/null")
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() && stdout.lines().any(|line| line == "peer.pem: OK") {
        return Verdict::Ok;
    }
    let lines = || stderr.lines().chain(stdout.lines());
    lines().find_map(parse_error_line).unwrap_or_else(|| {
        let first = lines().find(|line| !line.trim().is_empty());
        Verdict::Refused(first.unwrap_or("no output").trim().to_string())
    })
}

/// The time a case with no validation time runs at: now, as the oracles
/// run it.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// oxi-ssl's verdict on `case`, under the options [`verify_args`] gives the
/// oracles.
fn oxi_verdict(case: &Case) -> Verdict {
    let read =
        |der: &[u8]| Certificate::from_der(der).map_err(|err| Verdict::Refused(err.to_string()));
    let run = || -> Result<Verdict, Verdict> {
        let peer = read(&case.peer)?;
        let mut store = TrustStore::new();
        for der in &case.trusted {
            store.add(read(der)?);
        }
        let intermediates = case
            .untrusted
            .iter()
            .map(|der| read(der))
            .collect::<Result<Vec<_>, _>>()?;
        let time = case
            .time
            .and_then(|time| i64::try_from(time).ok())
            .unwrap_or_else(now);
        let time = date_time_from_unix(time).map_err(|err| Verdict::Refused(err.to_string()))?;
        let mut options = VerifyOptions::new(time);
        options.partial_chain = case.trusted.iter().any(|der| !self_issued(der));
        options.purpose = Purpose::from_name(case_purpose(case));
        for name in case.checked_names() {
            let identity = match name {
                PeerName::Dns(value) => ReferenceIdentity::dns(value),
                PeerName::Ip(value) => ReferenceIdentity::ip(value),
                PeerName::Rfc822(value) => ReferenceIdentity::email(value),
            };
            options
                .identities
                .push(identity.map_err(|err| Verdict::Refused(format!("{name:?}: {err}")))?);
        }
        if let Some(depth) = case.max_depth {
            options.max_depth = usize::try_from(depth).unwrap_or(usize::MAX);
        }
        Ok(match verify(&peer, &intermediates, &store, &options) {
            Ok(_) => Verdict::Ok,
            Err(err) => Verdict::Error {
                code: err.code(),
                depth: u32::try_from(err.depth()).unwrap_or(u32::MAX),
                text: err.text().to_string(),
            },
        })
    };
    run().unwrap_or_else(|verdict| verdict)
}

/// oxi-ssl's verdicts, on [`THREADS`] threads.
fn oxi_column(cases: &[Case]) -> Column {
    let next = AtomicUsize::new(0);
    let mut done: Vec<(usize, Verdict)> = thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(case) = cases.get(index) else {
                            return done;
                        };
                        done.push((index, oxi_verdict(case)));
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap_or_else(|_| panic!("worker panicked")))
            .collect()
    });
    done.sort_by_key(|&(index, _)| index);
    Column {
        name: "oxi-ssl".to_string(),
        verdicts: done.into_iter().map(|(_, verdict)| verdict).collect(),
    }
}

/// Every (oracle, case) run, on [`THREADS`] threads, as one column per
/// oracle.
fn oracle_columns(oracles: &[Oracle], cases: &[Case]) -> Vec<Column> {
    let next = AtomicUsize::new(0);
    let jobs = oracles.len() * cases.len();
    let mut done: Vec<(usize, Verdict)> = thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let job = next.fetch_add(1, Ordering::Relaxed);
                        let (Some(oracle), Some(case)) =
                            (oracles.get(job / cases.len()), cases.get(job % cases.len()))
                        else {
                            return done;
                        };
                        done.push((job, oracle_verdict(oracle, case)));
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap_or_else(|_| panic!("worker panicked")))
            .collect()
    });
    assert_eq!(done.len(), jobs);
    done.sort_by_key(|&(job, _)| job);
    let mut verdicts = done.into_iter().map(|(_, verdict)| verdict);
    oracles
        .iter()
        .map(|oracle| Column {
            name: oracle.version.clone(),
            verdicts: verdicts.by_ref().take(cases.len()).collect(),
        })
        .collect()
}

#[derive(Default)]
struct Tally {
    run: usize,
    agree: usize,
    disagree: usize,
}

impl Tally {
    fn add(&mut self, agrees: bool) {
        self.run += 1;
        if agrees {
            self.agree += 1;
        } else {
            self.disagree += 1;
        }
    }
}

impl fmt::Display for Tally {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} run, {} agree, {} disagree",
            self.run, self.agree, self.disagree
        )
    }
}

/// Prints one line per case (`id`, `expected`, then each column's verdict),
/// each column's totals against limbo's expected result by namespace, and
/// the cases where the columns differ on accept or reject.
fn summarize(cases: &[Case], columns: &[Column]) {
    let names: Vec<&str> = columns.iter().map(|column| column.name.as_str()).collect();
    println!("id\texpected\t{}", names.join("\t"));
    for (index, case) in cases.iter().enumerate() {
        let expected = match case.expected {
            Expected::Success => "SUCCESS",
            Expected::Failure => "FAILURE",
        };
        let verdicts: Vec<String> = columns
            .iter()
            .map(|column| column.verdicts[index].to_string())
            .collect();
        println!("{}\t{expected}\t{}", case.id, verdicts.join("\t"));
    }
    for column in columns {
        let mut total = Tally::default();
        let mut by_namespace: BTreeMap<&str, Tally> = BTreeMap::new();
        for (case, verdict) in cases.iter().zip(&column.verdicts) {
            let agrees = verdict.accepts() == (case.expected == Expected::Success);
            total.add(agrees);
            by_namespace
                .entry(case.namespace())
                .or_default()
                .add(agrees);
        }
        println!("== {}: {total}", column.name);
        for (namespace, tally) in by_namespace {
            println!("   {namespace}: {tally}");
        }
    }
    for (index, case) in cases.iter().enumerate() {
        let accepts: BTreeSet<bool> = columns
            .iter()
            .map(|column| column.verdicts[index].accepts())
            .collect();
        if accepts.len() > 1 {
            println!("columns differ: {}", case.id);
        }
    }
    for case in cases {
        let missing = unexpressed(case);
        if !missing.is_empty() {
            println!("not expressed: {}: {}", case.id, missing.join(", "));
        }
    }
}

#[test]
fn limbo_through_openssl_verify() {
    let cases = load_cases();
    check_schema(&cases);
    let oxi = oxi_column(&cases);
    assert_eq!(oxi.verdicts.len(), cases.len());
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_path_limbo: no oracle");
    }
    let mut columns = oracle_columns(&oracles, &cases);
    columns.push(oxi);
    for column in &columns {
        assert_eq!(column.verdicts.len(), cases.len(), "{}", column.name);
    }
    summarize(&cases, &columns);
}
