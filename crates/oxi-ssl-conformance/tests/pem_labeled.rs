//! The label-first read, `oxi_ssl::pem::decode_labeled`, against each
//! oracle's `openssl pkey -in`, which reads a key file the same way: it
//! takes the first key it can load and skips the blocks before it.
//!
//! Every case states which key pkey loads and what `decode_labeled` returns.
//! `decode_labeled` is checked on every run. The pkey column is checked when
//! an oracle is installed, and `--nocapture` prints the table that
//! `docs/research/pem-leniency.md` records.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;

use oxi_ssl::pem::{self, Error};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, oracles};

/// Which key a read gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    /// `ed25519.pkcs8.der`, or `ed25519.spki.der` in a public case.
    Ed25519,
    /// `x25519.pkcs8.der`.
    X25519,
    /// Bytes that are not a fixture.
    Other,
}

/// What `openssl pkey -in` does, with `-pubin` for a public case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pkey {
    Loads(Key),
    Fails,
}

struct Case {
    name: &'static str,
    public: bool,
    text: String,
    pkey: Pkey,
    decode: Result<Key, Error>,
}

struct Fixture {
    key_pem: String,
    other_key_pem: String,
    public_pem: String,
    other_public_pem: String,
    cert_pem: String,
    key: Vec<u8>,
    other_key: Vec<u8>,
    public: Vec<u8>,
}

impl Fixture {
    fn load() -> Self {
        let dir = vectors_dir().join("oracle-der");
        let read = |name: &str| {
            std::fs::read(dir.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"))
        };
        let text = |name: &str| String::from_utf8(read(name)).expect("fixture PEM is UTF-8");
        Self {
            key_pem: text("ed25519.pkcs8.pem"),
            other_key_pem: text("x25519.pkcs8.pem"),
            public_pem: text("ed25519.spki.pem"),
            other_public_pem: text("x25519.spki.pem"),
            cert_pem: text("cert.pem"),
            key: read("ed25519.pkcs8.der"),
            other_key: read("x25519.pkcs8.der"),
            public: read("ed25519.spki.der"),
        }
    }

    fn which(&self, der: &[u8]) -> Key {
        if der == self.key || der == self.public {
            Key::Ed25519
        } else if der == self.other_key {
            Key::X25519
        } else {
            Key::Other
        }
    }
}

fn block(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// The base64 lines of a fixture's PEM text, without its BEGIN and END.
fn body_lines(pem: &str) -> Vec<&str> {
    let lines: Vec<&str> = pem.lines().collect();
    lines[1..lines.len() - 1].to_vec()
}

fn cases(fixture: &Fixture) -> Vec<Case> {
    use Key::{Ed25519, Other, X25519};
    use Pkey::{Fails, Loads};

    let key = fixture.key_pem.as_str();
    let public = fixture.public_pem.as_str();
    let cert = body_lines(&fixture.cert_pem);
    let key_lines = body_lines(key);
    let bad_base64 = "MIIB*AAA\nAAAA";
    let encrypted_rsa = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n{}\n-----END RSA PRIVATE KEY-----\n",
        pem::base64::encode(&(0..64).collect::<Vec<u8>>())
    );
    let encrypted_key = encrypted_rsa.replace("RSA PRIVATE KEY", "PRIVATE KEY");
    let unterminated_cert = format!("-----BEGIN CERTIFICATE-----\n{}\n", cert[..3].join("\n"));
    let unterminated_key = format!("-----BEGIN PRIVATE KEY-----\n{}\n", key_lines[0]);
    let other_der = |label| block(label, &pem::base64::encode(&[0x30, 0x03, 0x02, 0x01, 0x00]));
    let cert_line = cert[0];

    let private = |name, text: String, pkey, decode| Case {
        name,
        public: false,
        text,
        pkey,
        decode,
    };
    let public_case = |name, text: String, pkey, decode| Case {
        name,
        public: true,
        text,
        pkey,
        decode,
    };
    let both = Loads(Ed25519);
    let read = Ok(Ed25519);

    vec![
        private(
            "bad base64 CERTIFICATE, then the key",
            block("CERTIFICATE", bad_base64) + key,
            both,
            read,
        ),
        private(
            "encrypted RSA PRIVATE KEY, then the key",
            encrypted_rsa.clone() + key,
            both,
            read,
        ),
        private(
            "unterminated CERTIFICATE, then the key",
            unterminated_cert.clone() + key,
            both,
            read,
        ),
        private(
            "bad base64 PRIVATE KEY, then the key",
            block("PRIVATE KEY", bad_base64) + key,
            both,
            read,
        ),
        private(
            "encrypted PRIVATE KEY with headers, then the key",
            encrypted_key + key,
            both,
            read,
        ),
        private(
            "unterminated PRIVATE KEY, then the key",
            unterminated_key + key,
            both,
            read,
        ),
        private(
            "PRIVATE KEY holding other DER, then the key",
            other_der("PRIVATE KEY") + key,
            both,
            Ok(Other),
        ),
        private(
            "CERTIFICATE closed by END X509 CRL, then the key",
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END X509 CRL-----\n{key}",
                cert.join("\n")
            ),
            both,
            read,
        ),
        private(
            "CERTIFICATE with a blank line and short lines, then the key",
            format!(
                "-----BEGIN CERTIFICATE-----\n\n{}\n-----END CERTIFICATE-----\n{key}",
                &cert.concat()[..100]
            ),
            both,
            read,
        ),
        private(
            "ENCRYPTED PRIVATE KEY, then the key",
            other_der("ENCRYPTED PRIVATE KEY") + key,
            both,
            read,
        ),
        private(
            "X25519 key, then the Ed25519 key",
            fixture.other_key_pem.clone() + key,
            Loads(X25519),
            Ok(X25519),
        ),
        private(
            "the key, then a bad base64 PRIVATE KEY",
            key.to_owned() + &block("PRIVATE KEY", bad_base64),
            both,
            read,
        ),
        private(
            "the key, then an unterminated CERTIFICATE",
            key.to_owned() + &unterminated_cert,
            both,
            read,
        ),
        private(
            "certificate, then the key",
            fixture.cert_pem.clone() + key,
            both,
            read,
        ),
        private(
            "BEGIN PRIVATE KEY line, then the key",
            format!("-----BEGIN PRIVATE KEY-----\n{key}"),
            Fails,
            read,
        ),
        private(
            "BEGIN CERTIFICATE line, then the key",
            format!("-----BEGIN CERTIFICATE-----\n{key}"),
            Fails,
            read,
        ),
        private(
            "BEGIN CERTIFICATE line and a blank line, then the key",
            format!("-----BEGIN CERTIFICATE-----\n\n{key}"),
            Fails,
            read,
        ),
        private(
            "BEGIN CERTIFICATE and one base64 line, then the key",
            format!("-----BEGIN CERTIFICATE-----\n{cert_line}\n{key}"),
            both,
            read,
        ),
        private(
            "BEGIN CERTIFICATE and two base64 lines, then the key",
            format!(
                "-----BEGIN CERTIFICATE-----\n{cert_line}\n{}\n{key}",
                cert[1]
            ),
            both,
            read,
        ),
        private(
            "BEGIN CERTIFICATE and a header line, then the key",
            format!("-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n{key}"),
            both,
            read,
        ),
        private(
            "BEGIN CERTIFICATE, a header line and a blank line, then the key",
            format!("-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n{key}"),
            both,
            read,
        ),
        private(
            "BEGIN CERTIFICATE, one line, END X509 CRL, then the key",
            format!("-----BEGIN CERTIFICATE-----\n{cert_line}\n-----END X509 CRL-----\n{key}"),
            both,
            read,
        ),
        private(
            "BEGIN CERTIFICATE then END X509 CRL, then the key",
            format!("-----BEGIN CERTIFICATE-----\n-----END X509 CRL-----\n{key}"),
            both,
            read,
        ),
        private(
            "BEGIN CERTIFICATE, one line, a line of hyphens, then the key",
            format!("-----BEGIN CERTIFICATE-----\n{cert_line}\n-----junk\n{key}"),
            both,
            read,
        ),
        private(
            "the key inside a CERTIFICATE block",
            format!("-----BEGIN CERTIFICATE-----\n{cert_line}\n{key}-----END CERTIFICATE-----\n"),
            both,
            read,
        ),
        private(
            "BEGIN PRIVATE KEY and one line of the key, then the key",
            format!("-----BEGIN PRIVATE KEY-----\n{}\n{key}", key_lines[0]),
            both,
            read,
        ),
        private(
            "BEGIN CERTIFICATE, one line, a blank line, then the key",
            format!("-----BEGIN CERTIFICATE-----\n{cert_line}\n\n{key}"),
            both,
            read,
        ),
        private(
            "text before a BEGIN line, then the key",
            format!("x-----BEGIN CERTIFICATE-----\n{key}"),
            both,
            read,
        ),
        private(
            "empty CERTIFICATE block, then the key",
            format!("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n{key}"),
            both,
            read,
        ),
        private(
            "CERTIFICATE whose END line has text after it, then the key",
            format!("-----BEGIN CERTIFICATE-----\n{cert_line}\n-----END CERTIFICATE-----x\n{key}"),
            both,
            read,
        ),
        private(
            "the key's END line runs into a BEGIN line",
            key.replace(
                "-----END PRIVATE KEY-----\n",
                "-----END PRIVATE KEY----------BEGIN X-----\n",
            ),
            Fails,
            Err(Error::LabelMismatch),
        ),
        public_case(
            "private key and a bad base64 CERTIFICATE, then the public key",
            key.to_owned() + &block("CERTIFICATE", bad_base64) + public,
            both,
            read,
        ),
        public_case(
            "bad base64 PUBLIC KEY, then the public key",
            block("PUBLIC KEY", bad_base64) + public,
            both,
            read,
        ),
        public_case(
            "encrypted RSA PRIVATE KEY, then the public key",
            encrypted_rsa + public,
            both,
            read,
        ),
        public_case(
            "unterminated CERTIFICATE, then the public key",
            unterminated_cert + public,
            both,
            read,
        ),
        public_case(
            "PUBLIC KEY holding other DER, then the public key",
            block("PUBLIC KEY", &pem::base64::encode(&[0x30, 0x00])) + public,
            both,
            Ok(Other),
        ),
        public_case(
            "private key, then the public key",
            key.to_owned() + public,
            both,
            read,
        ),
    ]
}

fn observed(fixture: &Fixture, case: &Case) -> Result<Key, Error> {
    let label = if case.public {
        "PUBLIC KEY"
    } else {
        "PRIVATE KEY"
    };
    pem::decode_labeled(case.text.as_bytes(), label).map(|block| fixture.which(block.contents()))
}

fn scratch_dir() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("pem-labeled");
    std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// Which key `openssl pkey` loads from `input`, told apart by the public
/// key it writes.
fn run_pkey(oracle: &Oracle, fixture: &Fixture, input: &Path, public: bool) -> Pkey {
    let mut command = oracle.command();
    command
        .args(["pkey", "-pubout", "-passin", "pass:", "-in"])
        .arg(input);
    if public {
        command.arg("-pubin");
    }
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output_in_time();
    match output {
        Ok(output) if output.status.success() => {
            let written = output.stdout.as_slice();
            Pkey::Loads(if written == fixture.public_pem.as_bytes() {
                Key::Ed25519
            } else if written == fixture.other_public_pem.as_bytes() {
                Key::X25519
            } else {
                Key::Other
            })
        }
        _ => Pkey::Fails,
    }
}

fn describe(decode: &Result<Key, Error>) -> String {
    match decode {
        Ok(key) => format!("{key:?}"),
        Err(err) => format!("`{err:?}`"),
    }
}

#[test]
fn decode_labeled_follows_the_table() {
    let fixture = Fixture::load();
    let mismatches: Vec<String> = cases(&fixture)
        .iter()
        .filter_map(|case| {
            let observed = observed(&fixture, case);
            (observed != case.decode).then(|| format!("{}: {observed:?}", case.name))
        })
        .collect();
    assert_eq!(mismatches, Vec::<String>::new());
}

#[test]
fn oracles_follow_the_table() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let fixture = Fixture::load();
    let cases = cases(&fixture);
    let dir = scratch_dir();
    let mut mismatches = Vec::new();
    let mut rows = vec![String::new(); cases.len()];
    let mut header = String::from("| Case |");
    for (index, oracle) in oracles.iter().enumerate() {
        let release = format!(
            "{}.{}.{}",
            oracle.release.0, oracle.release.1, oracle.release.2
        );
        header.push_str(&format!(" {release} pkey |"));
        for (number, case) in cases.iter().enumerate() {
            let input = dir.join(format!("{index}-{number}.pem"));
            std::fs::write(&input, &case.text)
                .unwrap_or_else(|err| panic!("{}: {err}", input.display()));
            let pkey = run_pkey(oracle, &fixture, &input, case.public);
            if pkey != case.pkey {
                mismatches.push(format!("{release} {}: pkey {pkey:?}", case.name));
            }
            rows[number].push_str(&format!(" {pkey:?} |"));
        }
    }
    println!("\n{header} oxi-ssl-pem `decode_labeled` |");
    for (case, row) in cases.iter().zip(&rows) {
        println!("| {} |{row} {} |", case.name, describe(&case.decode));
    }
    assert_eq!(mismatches, Vec::<String>::new());
}
