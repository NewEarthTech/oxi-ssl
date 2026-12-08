//! `verify -crl_download` against the `openssl` oracles, over a local
//! responder that serves CRLs this test signs: a clean CRL, one that
//! revokes, a stale one, PEM, one past the 32 MiB cap, a redirection to
//! HTTP and one to HTTPS, a missing one, and one sent as text. Each leaf
//! names its case in its CRL distribution point, and oxi-ssl must print
//! what each oracle prints: the exit status, stdout, and stderr without the
//! oracle's error-stack lines (docs/research/cli-verify.md,
//! "`-crl_download`"). Both oracles wait for ever on a distribution point
//! that refuses the connection, so that case runs oxi-ssl alone, which
//! gives up within its deadline.
//!
//! A CR, LF or NUL in a distribution point's URI or in a `Location` must
//! never reach a request: the responder records every request head
//! oxi-ssl sends, and each must be one `GET` line and one `Host` line.
//!
//! Under `-crl_download` both oracles take a certificate's CRLs from the
//! download and from `-CRLfile` alone: the CRLs of `-CAfile` and `-CApath`
//! are not used, so a CRL in the trust store neither stops the download
//! nor outranks it (`STORES`).

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl::asn1::DateTime;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder,
    CertificateRevocationList, CrlBuilder, CrlDistributionPoints, CrlNumber, DistributionPoint,
    DistributionPointName, Extension, GeneralName, KeyUsage, Name, RevokedCertificate,
    SubjectKeyIdentifier, Validity, subject_hash,
};
use oxi_ssl_conformance::{CommandDeadline, oracles};

/// How long any one command may run; the unreachable case's deadline is
/// 30 seconds.
const DEADLINE: Duration = Duration::from_secs(60);

/// Each case: the path its leaf names, and what the responder answers.
const CASES: [(&str, Answer); 13] = [
    ("good", Answer::Crl(Crl::Clean)),
    ("revoked", Answer::Crl(Crl::Revoking)),
    ("stale", Answer::Crl(Crl::Stale)),
    ("pem", Answer::Pem),
    ("large", Answer::Large),
    ("moved", Answer::Moved("302", &["http://{host}/good"])),
    ("secure", Answer::Moved("302", &["https://{host}/good"])),
    ("missing", Answer::Missing),
    ("text", Answer::Text),
    // Both oracles end a header at a CR and skip one that holds a NUL.
    (
        "loc-cr",
        Answer::Moved("302", &["http://{host}/revoked\rX-Injected: 1"]),
    ),
    (
        "loc-lf",
        Answer::Moved("302", &["http://{host}/revoked\nX-Injected: 1"]),
    ),
    (
        "loc-crlf",
        Answer::Moved("302", &["http://{host}/revoked\r\nX-Injected: 1"]),
    ),
    (
        "loc-nul",
        Answer::Moved("302", &["http://{host}/revoked\0tail"]),
    ),
];

/// Leaves whose distribution point names no case of its own: the file
/// each is written to, and its URI. Both oracles read a URI up to its
/// first NUL, and send nothing for one that holds a CR or LF.
const URIS: [(&str, &str); 5] = [
    ("uri-cr", "http://{host}/revoked\rX-Injected: 1"),
    ("uri-lf", "http://{host}/revoked\nX-Injected: 1"),
    (
        "uri-crlf",
        "http://{host}/revoked\r\nX-Injected: 1\r\n\r\nGET /smuggled",
    ),
    ("uri-nul", "http://{host}/revoked\0tail"),
    ("uri-nul-missing", "http://{host}/missing\0tail"),
];

/// Runs with CRLs beside the download: a name, the leaf, and the options
/// that say where the trust anchor and the CRLs come from. `root+clean.pem`
/// holds the root and the issuer's clean CRL, `root+newer.pem` a clean CRL
/// issued after the download's with a cRLNumber, `root+revoking.pem` one
/// that revokes the leaf; `capath/` is a hashed directory of the root and
/// the clean CRL; `revoking.crl` and `stale.crl` are given with `-CRLfile`.
const STORES: [(&str, &str, &[&str]); 7] = [
    (
        "store-clean-download-revokes",
        "revoked",
        &["-CAfile", "root+clean.pem"],
    ),
    (
        "store-newer-download-revokes",
        "revoked",
        &["-CAfile", "root+newer.pem"],
    ),
    (
        "capath-clean-download-revokes",
        "revoked",
        &["-CApath", "capath"],
    ),
    (
        "store-clean-download-fails",
        "missing",
        &["-CAfile", "root+clean.pem"],
    ),
    (
        "store-revokes-download-clean",
        "good",
        &["-CAfile", "root+revoking.pem"],
    ),
    (
        "crlfile-revokes-download-clean",
        "good",
        &["-CAfile", "root.pem", "-CRLfile", "revoking.crl"],
    ),
    (
        "crlfile-stale-download-revokes",
        "revoked",
        &["-CAfile", "root.pem", "-CRLfile", "stale.crl"],
    ),
];

#[derive(Clone, Copy)]
enum Crl {
    Clean,
    Revoking,
    Stale,
    /// Clean, issued after the others, with cRLNumber 3.
    Newer,
}

#[derive(Clone, Copy)]
enum Answer {
    Crl(Crl),
    Pem,
    Large,
    /// A redirection: its status code, and its `Location` values in
    /// order, `{host}` standing for the responder's address.
    Moved(&'static str, &'static [&'static str]),
    Missing,
    Text,
}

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

fn name(text: &str) -> Name {
    Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
}

fn date(year: u16) -> DateTime {
    DateTime::new(year, 1, 1, 0, 0, 0).expect("date")
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(SigningKey::from_seed(&[seed; 32]))
}

fn algorithm(key: &PrivateKey) -> Algorithm {
    Algorithm::for_key(key.algorithm(), None).expect("Ed25519")
}

fn ca_extensions(key: &PrivateKey) -> [Extension; 3] {
    [
        Extension::from_value(
            true,
            &BasicConstraints {
                ca: true,
                path_len_constraint: None,
            },
        ),
        Extension::from_value(
            true,
            &KeyUsage::new(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN).expect("key usage"),
        ),
        Extension::from_value(
            false,
            &SubjectKeyIdentifier::from_public_key(&key.public_key()).expect("key id"),
        ),
    ]
}

/// The responder's chain: root and int, and a leaf for `uri`.
struct Chain {
    root: Certificate,
    int: Certificate,
    int_key: PrivateKey,
}

impl Chain {
    fn new() -> Self {
        let (root_key, int_key) = (key(1), key(2));
        let validity = Validity::new(date(2026), date(2036));
        let mut root = CertificateBuilder::new(
            1.into(),
            name("root"),
            validity,
            name("root"),
            &root_key.public_key(),
        );
        for extension in ca_extensions(&root_key) {
            root = root.extension(extension);
        }
        let mut int = CertificateBuilder::new(
            2.into(),
            name("root"),
            validity,
            name("int"),
            &int_key.public_key(),
        );
        for extension in ca_extensions(&int_key) {
            int = int.extension(extension);
        }
        Self {
            root: root
                .sign_deterministic(&root_key, algorithm(&root_key))
                .expect("root"),
            int: int
                .sign_deterministic(&root_key, algorithm(&root_key))
                .expect("int"),
            int_key,
        }
    }

    /// A leaf, serial 4, whose one CRL distribution point is `uri`.
    fn leaf(&self, uri: &str) -> Certificate {
        let leaf_key = key(3);
        let points = Extension::from_value(
            false,
            &CrlDistributionPoints(vec![DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![GeneralName::Uri(
                    uri.to_string(),
                )])),
                reasons: None,
                crl_issuer: None,
            }]),
        );
        CertificateBuilder::new(
            4.into(),
            name("int"),
            Validity::new(date(2026), date(2036)),
            name("leaf"),
            &leaf_key.public_key(),
        )
        .extension(points)
        .sign_deterministic(&self.int_key, algorithm(&self.int_key))
        .expect("leaf")
    }

    fn crl(&self, kind: Crl) -> CertificateRevocationList {
        let (this, next) = match kind {
            Crl::Stale => (date(2020), date(2021)),
            Crl::Clean | Crl::Revoking => (date(2026), date(2036)),
            Crl::Newer => (
                DateTime::new(2026, 3, 1, 0, 0, 0).expect("date"),
                date(2036),
            ),
        };
        let mut builder = CrlBuilder::new(name("int"), this).next_update(next);
        match kind {
            Crl::Revoking => {
                builder = builder.revoke(RevokedCertificate::new(4.into(), date(2026)));
            }
            Crl::Newer => {
                builder = builder.extension(Extension::from_value(false, &CrlNumber::from(3)));
            }
            Crl::Clean | Crl::Stale => {}
        }
        builder
            .sign_deterministic(&self.int_key, algorithm(&self.int_key))
            .expect("crl")
    }
}

/// Every request head the responder has read, in order.
type Heads = Arc<Mutex<Vec<Vec<u8>>>>;

/// Serves `CASES` on `listener` until `stop`, recording each request head
/// in `heads`.
fn serve(listener: TcpListener, chain: Arc<Chain>, heads: Heads, stop: Arc<AtomicBool>) {
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("address").port();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => answer(stream, &chain, &heads, port),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn answer(mut stream: TcpStream, chain: &Chain, heads: &Heads, port: u16) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|read| read == 1) {
        head.push(byte[0]);
    }
    if !head.is_empty() {
        heads.lock().expect("heads").push(head.clone());
    }
    let path = head
        .split(|&b| b == b' ')
        .nth(1)
        .and_then(|path| std::str::from_utf8(path).ok())
        .unwrap_or_default()
        .trim_start_matches('/')
        .to_string();
    let found = CASES
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, answer)| *answer);
    let reply = |status: &str, headers: &str, body: &[u8]| {
        let mut out = format!("HTTP/1.0 {status}\r\n{headers}").into_bytes();
        out.extend(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        out.extend(body);
        out
    };
    let pkix = "Content-Type: application/pkix-crl\r\n";
    let host = format!("127.0.0.1:{port}");
    let bytes = match found {
        Some(Answer::Crl(kind)) => reply("200 OK", pkix, chain.crl(kind).to_der()),
        Some(Answer::Pem) => reply("200 OK", pkix, chain.crl(Crl::Clean).to_pem().as_bytes()),
        Some(Answer::Large) => {
            let length: u32 = (33 << 20) - 6;
            let mut out = format!(
                "HTTP/1.0 200 OK\r\n{pkix}Content-Length: {}\r\n\r\n",
                length + 6
            )
            .into_bytes();
            out.extend([0x30, 0x84]);
            out.extend(length.to_be_bytes());
            out
        }
        Some(Answer::Moved(status, locations)) => {
            let headers: String = locations
                .iter()
                .map(|location| format!("Location: {}\r\n", location.replace("{host}", &host)))
                .collect();
            reply(&format!("{status} Moved"), &headers, b"")
        }
        Some(Answer::Text) => reply(
            "200 OK",
            "Content-Type: text/plain\r\n",
            chain.crl(Crl::Clean).to_der(),
        ),
        Some(Answer::Missing) | None => reply("404 Not Found", "", b""),
    };
    let _ = stream.write_all(&bytes);
}

/// Whether `head` is one `GET` request line and one `Host` header, with
/// no CR, LF or NUL inside either.
fn well_formed(head: &[u8]) -> bool {
    let Some(lines) = head.strip_suffix(b"\r\n\r\n") else {
        return false;
    };
    let lines: Vec<&[u8]> = lines.split(|&b| b == b'\n').collect();
    let [request, host] = lines.as_slice() else {
        return false;
    };
    let Some(request) = request.strip_suffix(b"\r") else {
        return false;
    };
    request.starts_with(b"GET ")
        && request.ends_with(b" HTTP/1.0")
        && host.starts_with(b"Host: ")
        && ![request, *host]
            .iter()
            .any(|line| line.iter().any(|&b| b == b'\r' || b == 0))
}

/// What a run printed: exit status, stdout, and stderr without the
/// oracle's error-stack lines. `store` says where the trust anchor and
/// any CRLs come from.
fn run(binary: &Path, dir: &Path, store: &[&str], leaf: &str) -> (Option<i32>, String, String) {
    let output = Command::new(binary)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .args(["verify", "-crl_download", "-crl_check"])
        .args(store)
        .args(["-untrusted", "int.pem", "-attime", "1780272000", leaf])
        .output_within(DEADLINE)
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    let stderr = String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter(|line| !line.contains(":error:"))
        .map(|line| format!("{line}\n"))
        .collect();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr,
    )
}

#[test]
fn downloads_as_the_oracles_do() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli_crl_download");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch folder");
    let chain = Arc::new(Chain::new());
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let closed = TcpListener::bind("127.0.0.1:0").expect("listener");
    let closed_port = closed.local_addr().expect("address").port();
    drop(closed);
    fs::write(dir.join("root.pem"), chain.root.to_pem()).expect("root");
    fs::write(dir.join("int.pem"), chain.int.to_pem()).expect("int");
    for (file, kind) in [
        ("root+clean.pem", Crl::Clean),
        ("root+newer.pem", Crl::Newer),
        ("root+revoking.pem", Crl::Revoking),
    ] {
        let pem = chain.root.to_pem() + &chain.crl(kind).to_pem();
        fs::write(dir.join(file), pem).expect("store");
    }
    fs::write(dir.join("revoking.crl"), chain.crl(Crl::Revoking).to_pem()).expect("crl");
    fs::write(dir.join("stale.crl"), chain.crl(Crl::Stale).to_pem()).expect("crl");
    let capath = dir.join("capath");
    fs::create_dir_all(&capath).expect("capath");
    let hashed = |name: &Name, suffix: &str| format!("{:08x}.{suffix}", subject_hash(name));
    fs::write(
        capath.join(hashed(chain.root.subject(), "0")),
        chain.root.to_pem(),
    )
    .expect("root");
    let clean = chain.crl(Crl::Clean);
    fs::write(capath.join(hashed(clean.issuer(), "r0")), clean.to_pem()).expect("crl");
    let host = format!("127.0.0.1:{port}");
    let mut leaves = Vec::new();
    for (case, _) in CASES {
        leaves.push((case.to_string(), format!("http://{host}/{case}")));
    }
    for (file, uri) in URIS {
        leaves.push((file.to_string(), uri.replace("{host}", &host)));
    }
    for (file, uri) in &leaves {
        let leaf = chain.leaf(uri);
        fs::write(dir.join(format!("{file}.pem")), leaf.to_pem()).expect("leaf");
    }
    let unreachable = chain.leaf(&format!("http://127.0.0.1:{closed_port}/x.crl"));
    fs::write(dir.join("unreachable.pem"), unreachable.to_pem()).expect("leaf");
    let heads: Heads = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let (chain, heads, stop) = (Arc::clone(&chain), Arc::clone(&heads), Arc::clone(&stop));
        thread::spawn(move || serve(listener, chain, heads, stop))
    };

    let binary = oxi_ssl();
    let start = Instant::now();
    let ours = run(binary, &dir, &["-CAfile", "root.pem"], "unreachable.pem");
    let took = start.elapsed();
    assert_eq!(ours.0, Some(2), "unreachable: {ours:?}");
    assert!(
        ours.2.starts_with(&format!(
            "Unable to load CRL via CDP from http://127.0.0.1:{closed_port}/x.crl\n"
        )),
        "unreachable: {ours:?}"
    );
    assert!(took < DEADLINE, "unreachable took {took:?}");

    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP cli_crl_download: no oracle in OXI_SSL_ORACLES");
    }
    let mut runs: Vec<(String, String, &[&str])> = leaves
        .iter()
        .map(|(file, _)| (file.clone(), file.clone(), &["-CAfile", "root.pem"][..]))
        .collect();
    for (label, leaf, store) in STORES {
        runs.push((label.to_string(), leaf.to_string(), store));
    }
    let mut compared = 0;
    for (label, file, store) in &runs {
        let leaf = format!("{file}.pem");
        let sent = heads.lock().expect("heads").len();
        let ours = run(oxi_ssl(), &dir, store, &leaf);
        for head in &heads.lock().expect("heads")[sent..] {
            assert!(
                well_formed(head),
                "{label}: oxi-ssl sent {:?}",
                String::from_utf8_lossy(head)
            );
        }
        for oracle in &oracles {
            let theirs = run(&oracle.path, &dir, store, &leaf);
            assert_eq!(ours, theirs, "{label} against {}", oracle.path.display());
            compared += 1;
        }
        eprintln!(
            "{label}: {:?} {}",
            ours.0,
            ours.2.lines().next().unwrap_or_default()
        );
    }
    stop.store(true, Ordering::Relaxed);
    server.join().expect("responder");
    eprintln!("cli_crl_download: {compared} runs agree");
}
