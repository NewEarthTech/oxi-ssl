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
const CASES: [(&str, Answer); 20] = [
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
    // Both oracles follow a path on the same host, `//` included, a
    // Location without a scheme as http, the first Location that is not
    // empty, and no 307.
    ("rel", Answer::Moved("302", &["/revoked"])),
    ("rel-double", Answer::Moved("302", &["//{host}/revoked"])),
    ("no-scheme", Answer::Moved("302", &["{host}/revoked"])),
    (
        "other-scheme",
        Answer::Moved("302", &["ftp://{host}/revoked"]),
    ),
    (
        "two-locations",
        Answer::Moved("302", &["http://{host}/good", "http://{host}/revoked"]),
    ),
    (
        "empty-location-first",
        Answer::Moved("302", &["", "http://{host}/revoked"]),
    ),
    (
        "temporary",
        Answer::Moved("307", &["http://{host}/revoked"]),
    ),
];

/// Cases whose answer the responder builds from the number in the path,
/// each answer ending in the CRL that revokes: `statlen-N`, a status line
/// of N bytes with its line end; `hdrlen-N`, one header line of N bytes;
/// `hdr-N`, N header lines; `chain-N`, N redirections before the CRL;
/// `trailing` and `trailing-length`, four bytes after the CRL, without and
/// with a Content-Length that covers them; `huge`, a CRL of 33 MiB.
/// Both oracles refuse a line of 1,024 bytes and a 255th header line,
/// and follow 49 redirections but not 50.
const BUILT: [&str; 11] = [
    "huge",
    "trailing",
    "trailing-length",
    "chain-49",
    "chain-50",
    "statlen-1023",
    "statlen-1024",
    "hdrlen-1023",
    "hdrlen-1024",
    "hdr-254",
    "hdr-255",
];

/// Leaves whose distribution point names no case of its own: the file
/// each is written to, and its URI. Both oracles read a URI up to its
/// first NUL, and send nothing for one that holds a CR or LF.
const URIS: [(&str, &str); 6] = [
    ("uri-cr", "http://{host}/revoked\rX-Injected: 1"),
    ("uri-lf", "http://{host}/revoked\nX-Injected: 1"),
    (
        "uri-crlf",
        "http://{host}/revoked\r\nX-Injected: 1\r\n\r\nGET /smuggled",
    ),
    ("uri-nul", "http://{host}/revoked\0tail"),
    ("uri-nul-missing", "http://{host}/missing\0tail"),
    // Both oracles pass over an https URI to the first http one.
    (
        "uri-https-first",
        "https://{host}/good|http://{host}/revoked",
    ),
];

/// Runs with CRLs beside the download: a name, the leaf, and the options
/// that say where the trust anchor and the CRLs come from. `root+clean.pem`
/// holds the root and the issuer's clean CRL, `root+newer.pem` a clean CRL
/// issued after the download's with a cRLNumber, `root+revoking.pem` one
/// that revokes the leaf; `capath/` is a hashed directory of the root and
/// the clean CRL; `revoking.crl` and `stale.crl` are given with `-CRLfile`.
const STORES: [(&str, &str, &[&str]); 8] = [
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
    (
        "crlfile-stale-download-fails",
        "missing",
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

/// One CRL distribution point whose full name is the URIs `uris` holds,
/// parted by `|`.
fn points(uris: &str) -> Extension {
    Extension::from_value(
        false,
        &CrlDistributionPoints(vec![DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(
                uris.split('|')
                    .map(|uri| GeneralName::Uri(uri.to_string()))
                    .collect(),
            )),
            reasons: None,
            crl_issuer: None,
        }]),
    )
}

/// A second path, `sroot` to `sint` to a leaf, whose root and
/// intermediate share one key and each name a distribution point: the
/// leaf's CRL is clean, and the intermediate's carries a signature that
/// fails. Under `-crl_check_all` both oracles download both and report the
/// signature (8), which takes each download and its signature verdict
/// kept apart, though one key signed both.
struct Shared {
    root: Certificate,
    int: Certificate,
    leaf: Certificate,
    leaf_crl: Vec<u8>,
    int_crl: Vec<u8>,
}

impl Shared {
    fn new(host: &str) -> Self {
        let (shared, leaf_key) = (key(7), key(8));
        let validity = Validity::new(date(2026), date(2036));
        let issue = |serial: u64, (issuer, subject): (&str, &str), public: &PrivateKey, uri| {
            let mut builder = CertificateBuilder::new(
                serial.into(),
                name(issuer),
                validity,
                name(subject),
                &public.public_key(),
            );
            if subject != "sleaf" {
                for extension in ca_extensions(public) {
                    builder = builder.extension(extension);
                }
            }
            if let Some(uri) = uri {
                builder = builder.extension(points(uri));
            }
            builder
                .sign_deterministic(&shared, algorithm(&shared))
                .expect("certificate")
        };
        let int_uri = format!("http://{host}/shared-int-crl");
        let leaf_uri = format!("http://{host}/shared-leaf-crl");
        let crl = |issuer: &str| {
            CrlBuilder::new(name(issuer), date(2026))
                .next_update(date(2036))
                .sign_deterministic(&shared, algorithm(&shared))
                .expect("crl")
                .into_der()
        };
        let mut int_crl = crl("sroot");
        if let Some(last) = int_crl.last_mut() {
            *last ^= 1;
        }
        Self {
            root: issue(1, ("sroot", "sroot"), &shared, None),
            int: issue(2, ("sroot", "sint"), &shared, Some(&int_uri)),
            leaf: issue(3, ("sint", "sleaf"), &leaf_key, Some(&leaf_uri)),
            leaf_crl: crl("sint"),
            int_crl,
        }
    }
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

    /// A leaf, serial 4, whose one CRL distribution point names the URIs
    /// `uris` holds, parted by `|`.
    fn leaf(&self, uris: &str) -> Certificate {
        let leaf_key = key(3);
        let points = points(uris);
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

    /// A clean CRL of 33 MiB, its size in one extension.
    fn huge(&self) -> Vec<u8> {
        const BLOB: usize = 33 << 20;
        let size = u32::try_from(BLOB).expect("size").to_be_bytes();
        let blob = [&[0x04, 0x84][..], &size, &vec![0; BLOB]].concat();
        let oid = "1.2.3.4".parse().expect("OID");
        CrlBuilder::new(name("int"), date(2026))
            .next_update(date(2036))
            .extension(Extension::new(oid, false, blob).expect("extension"))
            .sign_deterministic(&self.int_key, algorithm(&self.int_key))
            .expect("crl")
            .into_der()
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

/// What the responder was asked for: the path without its leading `/`,
/// whether the request named the server in full, as one sent through a
/// proxy does, and the responder's port.
struct Asked<'a> {
    path: &'a str,
    proxied: bool,
    port: u16,
}

/// Serves on `listener` until `stop`, answering each request with what
/// `reply` gives and recording each request head in `heads`.
fn serve(
    listener: TcpListener,
    heads: Heads,
    stop: Arc<AtomicBool>,
    reply: impl Fn(&Asked<'_>) -> Vec<u8>,
) {
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("address").port();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => answer(stream, &heads, port, &reply),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn answer(mut stream: TcpStream, heads: &Heads, port: u16, reply: &impl Fn(&Asked<'_>) -> Vec<u8>) {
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
    let target = head
        .split(|&b| b == b' ')
        .nth(1)
        .and_then(|target| std::str::from_utf8(target).ok())
        .unwrap_or_default();
    let (path, proxied) = match target.strip_prefix("http://") {
        Some(rest) => (rest.find('/').map_or("", |at| &rest[at..]), true),
        None => (target, false),
    };
    let asked = Asked {
        path: path.trim_start_matches('/'),
        proxied,
        port,
    };
    let _ = stream.write_all(&reply(&asked));
    linger(&mut stream);
}

/// `serve` reads what a client sends past its request's head, an injected
/// second request included, before it closes, so the close is a FIN and
/// not the reset of a socket closed with bytes unread, which on Windows
/// drops the answer before the client reads it.
#[test]
fn the_responder_reads_what_is_left_before_it_closes() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listens");
    let port = listener.local_addr().expect("address").port();
    let heads = Heads::default();
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let (heads, stop) = (Arc::clone(&heads), Arc::clone(&stop));
        thread::spawn(move || serve(listener, heads, stop, |_| ok(b"crl")))
    };
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connects");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream
        .write_all(b"GET /revoked HTTP/1.0\r\n\r\nGET /smuggled HTTP/1.0\r\nX-Injected: 1\r\n\r\n")
        .expect("sends");
    let mut answer = Vec::new();
    let read = stream.read_to_end(&mut answer);
    stop.store(true, Ordering::Relaxed);
    server.join().expect("the responder ends");
    assert!(read.is_ok(), "{read:?} after {} bytes", answer.len());
    assert!(answer.starts_with(b"HTTP/1.0 200 OK"), "{answer:?}");
}

/// How long the responder reads what a client sends after its answer,
/// and how much it reads, as the CLI's responders do (`http.rs`).
const LINGER: Duration = Duration::from_secs(1);
const LINGER_BYTES: usize = 2 << 20;

/// Shuts `stream`'s write side and reads what the client sends until it
/// closes, [`LINGER`] passes, or [`LINGER_BYTES`] have come.
fn linger(stream: &mut TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let start = Instant::now();
    let mut buffer = [0u8; 16_384];
    let mut taken = 0;
    while taken < LINGER_BYTES {
        let Some(left) = LINGER
            .checked_sub(start.elapsed())
            .filter(|left| !left.is_zero())
        else {
            return;
        };
        if stream.set_read_timeout(Some(left)).is_err() {
            return;
        }
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(read) => taken += read,
        }
    }
}

/// A `200` answer carrying `der`.
fn ok(der: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", der.len()).into_bytes();
    out.extend_from_slice(der);
    out
}

/// What the responder answers for `CASES`, `BUILT` and the shared path.
fn reply_case(chain: &Chain, shared: &Shared, asked: &Asked<'_>) -> Vec<u8> {
    let (path, port) = (asked.path, asked.port);
    match path {
        "shared-leaf-crl" => return ok(&shared.leaf_crl),
        "shared-int-crl" => return ok(&shared.int_crl),
        // A CRL that verifies but is larger than the 32 MiB both oracles
        // take.
        "huge" => {
            static HUGE: OnceLock<Vec<u8>> = OnceLock::new();
            return ok(HUGE.get_or_init(|| chain.huge()));
        }
        // Four bytes after the CRL: left unread without a Content-Length,
        // and refused when one covers them, in both oracles.
        "trailing" | "trailing-length" => {
            let der = chain.crl(Crl::Revoking).to_der().to_vec();
            let length = if path == "trailing" {
                String::new()
            } else {
                format!("Content-Length: {}\r\n", der.len() + 4)
            };
            let mut out = format!("HTTP/1.0 200 OK\r\n{length}\r\n").into_bytes();
            out.extend_from_slice(&der);
            out.extend_from_slice(b"JUNK");
            return out;
        }
        _ => {}
    }
    if path == "proxy-only" {
        let crl = chain.crl(if asked.proxied {
            Crl::Revoking
        } else {
            Crl::Clean
        });
        return ok(crl.to_der());
    }
    if let Some((kind, count)) = path.split_once('-')
        && let Ok(count) = count.parse::<usize>()
    {
        let head = match kind {
            "statlen" => format!("HTTP/1.0 200 {}\r\n", "O".repeat(count - 15)),
            "hdrlen" => format!("HTTP/1.0 200 OK\r\nX-a: {}\r\n", "b".repeat(count - 7)),
            "hdr" => format!("HTTP/1.0 200 OK\r\n{}", "X-a: b\r\n".repeat(count)),
            "chain" if count > 0 => format!(
                "HTTP/1.0 302 Found\r\nLocation: http://127.0.0.1:{port}/chain-{}\r\n",
                count - 1
            ),
            "chain" => "HTTP/1.0 200 OK\r\n".to_string(),
            _ => String::new(),
        };
        if !head.is_empty() {
            let mut out = head.into_bytes();
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(chain.crl(Crl::Revoking).to_der());
            return out;
        }
    }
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
    match found {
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
    }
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
/// One run: what it is called, the leaf, the options that say where the
/// trust anchor and CRLs come from, and the proxy variables set.
struct Run {
    label: String,
    leaf: String,
    store: Vec<String>,
    env: Vec<(&'static str, String)>,
}

impl Run {
    fn new(label: &str, leaf: &str, store: &[&str]) -> Self {
        Self {
            label: label.to_string(),
            leaf: leaf.to_string(),
            store: store.iter().map(ToString::to_string).collect(),
            env: Vec::new(),
        }
    }
}

/// The proxy variables a run sets, or clears.
const PROXY_VARIABLES: [&str; 4] = ["http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY"];

fn run(binary: &Path, dir: &Path, case: &Run) -> (Option<i32>, String, String) {
    let mut command = Command::new(binary);
    for name in PROXY_VARIABLES {
        command.env_remove(name);
    }
    let output = command
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .envs(case.env.iter().map(|(name, value)| (name, value)))
        .args(["verify", "-crl_download", "-crl_check"])
        .args(&case.store)
        .args(["-untrusted", "int.pem", "-attime", "1780272000"])
        .arg(format!("{}.pem", case.leaf))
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
    for case in CASES.iter().map(|(case, _)| *case).chain(BUILT) {
        leaves.push((case.to_string(), format!("http://{host}/{case}")));
    }
    for (file, uri) in URIS {
        leaves.push((file.to_string(), uri.replace("{host}", &host)));
    }
    for (file, uri) in &leaves {
        let leaf = chain.leaf(uri);
        fs::write(dir.join(format!("{file}.pem")), leaf.to_pem()).expect("leaf");
    }
    for (file, uri) in [
        (
            "via-proxy",
            "http://crl.example.invalid/revoked".to_string(),
        ),
        ("proxy-only", format!("http://{host}/proxy-only")),
    ] {
        fs::write(dir.join(format!("{file}.pem")), chain.leaf(&uri).to_pem()).expect("leaf");
    }
    let shared = Shared::new(&host);
    for (file, certificate) in [
        ("sroot", &shared.root),
        ("sint", &shared.int),
        ("shared", &shared.leaf),
    ] {
        fs::write(dir.join(format!("{file}.pem")), certificate.to_pem()).expect("shared");
    }
    let unreachable = chain.leaf(&format!("http://127.0.0.1:{closed_port}/x.crl"));
    fs::write(dir.join("unreachable.pem"), unreachable.to_pem()).expect("leaf");
    let heads: Heads = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let (chain, heads, stop) = (Arc::clone(&chain), Arc::clone(&heads), Arc::clone(&stop));
        thread::spawn(move || {
            serve(listener, heads, stop, |asked| {
                reply_case(&chain, &shared, asked)
            });
        })
    };

    let binary = oxi_ssl();
    let start = Instant::now();
    let ours = run(
        binary,
        &dir,
        &Run::new("unreachable", "unreachable", &["-CAfile", "root.pem"]),
    );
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
    let mut runs: Vec<Run> = leaves
        .iter()
        .map(|(file, _)| Run::new(file, file, &["-CAfile", "root.pem"]))
        .collect();
    for (label, leaf, store) in STORES {
        runs.push(Run::new(label, leaf, store));
    }
    // A proxy, as both oracles take it from the environment: the leaf
    // `via-proxy` names a host that does not resolve, and `proxy-only`
    // is answered with the CRL that revokes only through the proxy.
    runs.push(Run::new(
        "shared-key-two-downloads",
        "shared",
        &[
            "-crl_check_all",
            "-CAfile",
            "sroot.pem",
            "-untrusted",
            "sint.pem",
        ],
    ));
    let proxy = format!("http://127.0.0.1:{port}");
    for (label, leaf, env) in [
        ("proxy", "via-proxy", vec![("http_proxy", proxy.clone())]),
        (
            "proxy-upper",
            "via-proxy",
            vec![("HTTP_PROXY", proxy.clone())],
        ),
        (
            "no-proxy",
            "proxy-only",
            vec![
                ("http_proxy", proxy.clone()),
                ("no_proxy", "x,127.0.0.1".into()),
            ],
        ),
        (
            "no-proxy-other",
            "proxy-only",
            vec![
                ("http_proxy", proxy.clone()),
                ("NO_PROXY", "127.0.0.2".into()),
            ],
        ),
    ] {
        runs.push(Run {
            env,
            ..Run::new(label, leaf, &["-CAfile", "root.pem"])
        });
    }
    let mut compared = 0;
    for case in &runs {
        let label = &case.label;
        let sent = heads.lock().expect("heads").len();
        let ours = run(oxi_ssl(), &dir, case);
        for head in &heads.lock().expect("heads")[sent..] {
            assert!(
                well_formed(head),
                "{label}: oxi-ssl sent {:?}",
                String::from_utf8_lossy(head)
            );
        }
        for oracle in &oracles {
            let theirs = run(&oracle.path, &dir, case);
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

/// The peak resident memory of process `pid` so far, in KiB, from
/// `/proc`: `VmHWM`.
#[cfg(target_os = "linux")]
fn peak_kib(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Memory stays flat however many big CRLs a path downloads, as in both
/// oracles: `-crl_check_all` on a path of six intermediates, each CRL
/// holding one extension of nearly 32 MiB. Kept until the target ended,
/// the seven CRLs took about 64 MiB each; 4.1.1 peaks near 205 MiB.
#[cfg(target_os = "linux")]
#[test]
fn memory_stays_flat_across_big_downloads() {
    use std::process::Stdio;

    const DEPTH: u8 = 6;
    const BLOB: usize = (32 << 20) - 1024;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli_crl_download_memory");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch folder");
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let names: Vec<String> = (0..=DEPTH).map(|depth| format!("ca{depth}")).collect();
    let keys: Vec<PrivateKey> = (0..=DEPTH).map(|depth| key(20 + depth)).collect();
    let point = |issuer: u8| {
        Extension::from_value(
            false,
            &CrlDistributionPoints(vec![DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![GeneralName::Uri(
                    format!("http://127.0.0.1:{port}/big/{issuer}"),
                )])),
                reasons: None,
                crl_issuer: None,
            }]),
        )
    };
    let validity = Validity::new(date(2026), date(2036));
    let mut pem = String::new();
    for depth in 0..=DEPTH {
        let index = usize::from(depth);
        let issuer = index.saturating_sub(1);
        let mut builder = CertificateBuilder::new(
            u64::from(depth + 1).into(),
            name(&names[issuer]),
            validity,
            name(&names[index]),
            &keys[index].public_key(),
        );
        for extension in ca_extensions(&keys[index]) {
            builder = builder.extension(extension);
        }
        if depth > 0 {
            builder = builder.extension(point(depth - 1));
        }
        let certificate = builder
            .sign_deterministic(&keys[issuer], algorithm(&keys[issuer]))
            .expect("CA");
        let file = if depth == 0 {
            "root.pem"
        } else {
            "untrusted.pem"
        };
        if depth == 0 {
            fs::write(dir.join(file), certificate.to_pem()).expect("root");
        } else {
            pem.push_str(&certificate.to_pem());
        }
    }
    fs::write(dir.join("untrusted.pem"), pem).expect("intermediates");
    let leaf_key = key(19);
    let last = usize::from(DEPTH);
    let leaf = CertificateBuilder::new(
        99.into(),
        name(&names[last]),
        validity,
        name("leaf"),
        &leaf_key.public_key(),
    )
    .extension(point(DEPTH))
    .sign_deterministic(&keys[last], algorithm(&keys[last]))
    .expect("leaf");
    fs::write(dir.join("leaf.pem"), leaf.to_pem()).expect("leaf");
    let blob = [
        &[0x04, 0x84][..],
        &u32::try_from(BLOB).expect("size").to_be_bytes(),
        &vec![0; BLOB],
    ]
    .concat();
    let crls: Vec<Vec<u8>> = (0..=DEPTH)
        .map(|depth| {
            let index = usize::from(depth);
            let extension = Extension::new("1.2.3.4".parse().expect("OID"), false, blob.clone())
                .expect("extension");
            let crl = CrlBuilder::new(name(&names[index]), date(2026))
                .next_update(date(2036))
                .extension(extension)
                .sign_deterministic(&keys[index], algorithm(&keys[index]))
                .expect("CRL");
            let der = crl.to_der();
            let mut out =
                format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", der.len()).into_bytes();
            out.extend_from_slice(der);
            out
        })
        .collect();
    drop(blob);
    let heads: Heads = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let (heads, stop) = (Arc::clone(&heads), Arc::clone(&stop));
        thread::spawn(move || {
            serve(listener, heads, stop, |asked| {
                asked
                    .path
                    .strip_prefix("big/")
                    .and_then(|depth| depth.parse::<usize>().ok())
                    .and_then(|depth| crls.get(depth).cloned())
                    .unwrap_or_else(|| b"HTTP/1.0 404 Not Found\r\n\r\n".to_vec())
            });
        })
    };
    let mut child = Command::new(oxi_ssl())
        .current_dir(&dir)
        .env("OPENSSL_CONF", "/dev/null")
        .args([
            "verify",
            "-crl_download",
            "-crl_check_all",
            "-CAfile",
            "root.pem",
        ])
        .args([
            "-untrusted",
            "untrusted.pem",
            "-attime",
            "1780272000",
            "leaf.pem",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("oxi-ssl");
    let deadline = Instant::now() + DEADLINE;
    let mut peak = 0;
    let start = Instant::now();
    let status = loop {
        if let Some(kib) = peak_kib(child.id()) {
            peak = peak.max(kib);
        }
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        assert!(Instant::now() < deadline, "oxi-ssl ran past {DEADLINE:?}");
        thread::sleep(Duration::from_millis(2));
    };
    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        out.read_to_string(&mut stdout).expect("stdout");
    }
    stop.store(true, Ordering::Relaxed);
    server.join().expect("responder");
    assert!(status.success(), "{stdout}");
    assert_eq!(heads.lock().expect("heads").len(), usize::from(DEPTH) + 1);
    eprintln!(
        "cli_crl_download: {} CRLs, peak {} MiB, {:?}",
        DEPTH + 1,
        peak >> 10,
        start.elapsed()
    );
    assert!(peak < 320 << 10, "peak {} MiB", peak >> 10);
}
