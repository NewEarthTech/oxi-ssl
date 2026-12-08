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

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl::asn1::DateTime;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::attribute;
use oxi_ssl::x509::{
    Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder,
    CertificateRevocationList, CrlBuilder, CrlDistributionPoints, DistributionPoint,
    DistributionPointName, Extension, GeneralName, KeyUsage, Name, RevokedCertificate,
    SubjectKeyIdentifier, Validity,
};
use oxi_ssl_conformance::{CommandDeadline, oracles};

/// How long any one command may run; the unreachable case's deadline is
/// 30 seconds.
const DEADLINE: Duration = Duration::from_secs(60);

/// Each case: the path its leaf names, and what the responder answers.
const CASES: [(&str, Answer); 9] = [
    ("good", Answer::Crl(Crl::Clean)),
    ("revoked", Answer::Crl(Crl::Revoking)),
    ("stale", Answer::Crl(Crl::Stale)),
    ("pem", Answer::Pem),
    ("large", Answer::Large),
    ("moved", Answer::Moved("http")),
    ("secure", Answer::Moved("https")),
    ("missing", Answer::Missing),
    ("text", Answer::Text),
];

#[derive(Clone, Copy)]
enum Crl {
    Clean,
    Revoking,
    Stale,
}

#[derive(Clone, Copy)]
enum Answer {
    Crl(Crl),
    Pem,
    Large,
    Moved(&'static str),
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
        };
        let mut builder = CrlBuilder::new(name("int"), this).next_update(next);
        if let Crl::Revoking = kind {
            builder = builder.revoke(RevokedCertificate::new(4.into(), date(2026)));
        }
        builder
            .sign_deterministic(&self.int_key, algorithm(&self.int_key))
            .expect("crl")
    }
}

/// Serves `CASES` on `listener` until `stop`.
fn serve(listener: TcpListener, chain: Arc<Chain>, stop: Arc<AtomicBool>) {
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("address").port();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => answer(stream, &chain, port),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn answer(mut stream: TcpStream, chain: &Chain, port: u16) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|read| read == 1) {
        head.push(byte[0]);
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
        Some(Answer::Moved(scheme)) => reply(
            "302 Found",
            &format!("Location: {scheme}://127.0.0.1:{port}/good\r\n"),
            b"",
        ),
        Some(Answer::Text) => reply(
            "200 OK",
            "Content-Type: text/plain\r\n",
            chain.crl(Crl::Clean).to_der(),
        ),
        Some(Answer::Missing) | None => reply("404 Not Found", "", b""),
    };
    let _ = stream.write_all(&bytes);
}

/// What a run printed: exit status, stdout, and stderr without the
/// oracle's error-stack lines.
fn run(binary: &Path, dir: &Path, leaf: &str) -> (Option<i32>, String, String) {
    let output = Command::new(binary)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .args([
            "verify",
            "-crl_download",
            "-crl_check",
            "-CAfile",
            "root.pem",
        ])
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
    for (case, _) in CASES {
        let leaf = chain.leaf(&format!("http://127.0.0.1:{port}/{case}"));
        fs::write(dir.join(format!("{case}.pem")), leaf.to_pem()).expect("leaf");
    }
    let unreachable = chain.leaf(&format!("http://127.0.0.1:{closed_port}/x.crl"));
    fs::write(dir.join("unreachable.pem"), unreachable.to_pem()).expect("leaf");
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let (chain, stop) = (Arc::clone(&chain), Arc::clone(&stop));
        thread::spawn(move || serve(listener, chain, stop))
    };

    let binary = oxi_ssl();
    let start = Instant::now();
    let ours = run(binary, &dir, "unreachable.pem");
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
    let mut compared = 0;
    for (case, _) in CASES {
        let leaf = format!("{case}.pem");
        let ours = run(oxi_ssl(), &dir, &leaf);
        for oracle in &oracles {
            let theirs = run(&oracle.path, &dir, &leaf);
            assert_eq!(ours, theirs, "{case} against {}", oracle.path.display());
            compared += 1;
        }
        eprintln!(
            "{case}: {:?} {}",
            ours.0,
            ours.2.lines().next().unwrap_or_default()
        );
    }
    stop.store(true, Ordering::Relaxed);
    server.join().expect("responder");
    eprintln!("cli_crl_download: {compared} runs agree");
}
