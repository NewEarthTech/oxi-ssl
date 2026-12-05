//! Key files with several PEM blocks, read by `PrivateKey::from_pem` and
//! `PublicKey::from_pem` and by each oracle's `openssl pkey`. Both read the
//! first block with the key's label that decodes and skip the blocks before
//! it: a broken block, a block with RFC 1421 headers, an unterminated BEGIN
//! line, or a block with another label.
//!
//! Each case records which key oxi-ssl reads, or its error, and which key
//! the oracle reads, told apart by the DER each writes back. The inputs are
//! built here from committed fixtures, so `pem_files_read_as_recorded`
//! checks oxi-ssl on every run, and `oracles_read_pem_files_as_recorded`
//! checks every oracle from `oracles()` on the same bytes.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use oxi_ssl::asn1::{Error as DerError, Tag};
use oxi_ssl::pem::{self, Error as PemError};
use oxi_ssl::pkcs::{Error, PrivateKey, PublicKey};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::oracles;

/// Which key a read gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    /// `keys/ED25519/priv.pem`, or its `pub.pem` in a public case.
    Ed25519,
    /// `keys/X25519/priv.pem`.
    X25519,
}

struct Case {
    name: &'static str,
    public: bool,
    text: String,
    oxi: Result<Key, Error>,
    oracle: Option<Key>,
}

struct Fixtures {
    key: String,
    public: String,
    other_key: String,
    certificate: String,
}

impl Fixtures {
    fn load() -> Self {
        let keys = vectors_dir().join("oracle/4.1.1/keys");
        let read = |path: &Path| {
            fs::read_to_string(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
        };
        Self {
            key: read(&keys.join("ED25519/priv.pem")),
            public: read(&keys.join("ED25519/pub.pem")),
            other_key: read(&keys.join("X25519/priv.pem")),
            certificate: read(&vectors_dir().join("oracle-der/cert.pem")),
        }
    }

    /// The DER of each key, as the fixture's PEM holds it.
    fn der(&self, key: Key, public: bool) -> Vec<u8> {
        let text = match (key, public) {
            (Key::Ed25519, false) => &self.key,
            (Key::Ed25519, true) => &self.public,
            (Key::X25519, _) => &self.other_key,
        };
        pem::decode(text.as_bytes())
            .expect("fixture PEM")
            .contents()
            .to_vec()
    }

    fn which(&self, der: &[u8], public: bool) -> Option<Key> {
        [Key::Ed25519, Key::X25519]
            .into_iter()
            .find(|&key| self.der(key, public) == der)
    }
}

fn block(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

fn cases(fixtures: &Fixtures) -> Vec<Case> {
    let key = fixtures.key.as_str();
    let public = fixtures.public.as_str();
    let certificate_lines: Vec<&str> = fixtures.certificate.lines().collect();
    let bad_base64 = "MIIB*AAA\nAAAA";
    let headers =
        "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n";
    let encrypted = |label: &str| {
        let body: Vec<u8> = (0..64).collect();
        block(label, &format!("{headers}{}", pem::base64::encode(&body)))
    };
    let unterminated = |label: &str| {
        format!(
            "-----BEGIN {label}-----\n{}\n",
            certificate_lines[1..4].join("\n")
        )
    };
    let not_a_key =
        |label: &str| block(label, &pem::base64::encode(&[0x30, 0x03, 0x02, 0x01, 0x00]));

    let private = |name, text: String, oxi, oracle| Case {
        name,
        public: false,
        text,
        oxi,
        oracle,
    };
    let public_case = |name, text: String, oxi, oracle| Case {
        name,
        public: true,
        text,
        oxi,
        oracle,
    };
    let read = Ok(Key::Ed25519);
    let loads = Some(Key::Ed25519);

    vec![
        private("the key alone", key.to_owned(), read, loads),
        private(
            "a CERTIFICATE with bad base64, then the key",
            block("CERTIFICATE", bad_base64) + key,
            read,
            loads,
        ),
        private(
            "an encrypted RSA PRIVATE KEY with headers, then the key",
            encrypted("RSA PRIVATE KEY") + key,
            read,
            loads,
        ),
        private(
            "an unterminated CERTIFICATE, then the key",
            unterminated("CERTIFICATE") + key,
            read,
            loads,
        ),
        private(
            "a PRIVATE KEY with bad base64, then the key",
            block("PRIVATE KEY", bad_base64) + key,
            read,
            loads,
        ),
        private(
            "a PRIVATE KEY with headers, then the key",
            encrypted("PRIVATE KEY") + key,
            read,
            loads,
        ),
        private(
            "an unterminated PRIVATE KEY, then the key",
            unterminated("PRIVATE KEY") + key,
            read,
            loads,
        ),
        private(
            "the certificate, then the key",
            fixtures.certificate.clone() + key,
            read,
            loads,
        ),
        private(
            "an X25519 key, then the Ed25519 key",
            fixtures.other_key.clone() + key,
            Ok(Key::X25519),
            Some(Key::X25519),
        ),
        private(
            "a PRIVATE KEY that is not a key, then the key",
            not_a_key("PRIVATE KEY") + key,
            Err(Error::Der(DerError::Truncated)),
            loads,
        ),
        private(
            "the certificate alone",
            fixtures.certificate.clone(),
            Err(Error::MissingPemBlock),
            None,
        ),
        private(
            "a PRIVATE KEY with bad base64 alone",
            block("PRIVATE KEY", bad_base64),
            Err(Error::Pem(PemError::InvalidBase64)),
            None,
        ),
        public_case(
            "the private key and a CERTIFICATE with bad base64, then the public key",
            key.to_owned() + &block("CERTIFICATE", bad_base64) + public,
            read,
            loads,
        ),
        public_case(
            "a PUBLIC KEY with bad base64, then the public key",
            block("PUBLIC KEY", bad_base64) + public,
            read,
            loads,
        ),
        public_case(
            "an unterminated PUBLIC KEY, then the public key",
            unterminated("PUBLIC KEY") + public,
            read,
            loads,
        ),
        public_case(
            "a PUBLIC KEY that is not a key, then the public key",
            not_a_key("PUBLIC KEY") + public,
            Err(Error::Der(DerError::UnexpectedTag {
                expected: Tag::SEQUENCE,
                found: Tag::INTEGER,
            })),
            loads,
        ),
    ]
}

fn read(fixtures: &Fixtures, case: &Case) -> Result<Key, Error> {
    let der = if case.public {
        PublicKey::from_pem(case.text.as_bytes())?.to_der()
    } else {
        PrivateKey::from_pem(case.text.as_bytes())?
            .to_der()
            .to_vec()
    };
    Ok(fixtures
        .which(&der, case.public)
        .unwrap_or_else(|| panic!("{}: read a key that is no fixture", case.name)))
}

#[test]
fn pem_files_read_as_recorded() {
    let fixtures = Fixtures::load();
    let cases = cases(&fixtures);
    let differences: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let read = read(&fixtures, case);
            (read != case.oxi).then(|| format!("{}: {read:?}, recorded {:?}", case.name, case.oxi))
        })
        .collect();
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    eprintln!("{} PEM key files read by oxi-ssl as recorded", cases.len());
}

#[test]
fn oracles_read_pem_files_as_recorded() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let fixtures = Fixtures::load();
    let cases = cases(&fixtures);
    let mut differences = Vec::new();
    for oracle in &oracles {
        let (major, minor, patch) = oracle.release;
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("keys_pem")
            .join(format!("{major}.{minor}.{patch}"));
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        for (index, case) in cases.iter().enumerate() {
            let path = dir.join(format!("case-{index}.pem"));
            fs::write(&path, &case.text).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            let mut command = oracle.command();
            command
                .args(["pkey", "-passin", "pass:", "-outform", "DER", "-in"])
                .arg(&path)
                .env("OPENSSL_CONF", "/dev/null")
                .stdin(std::process::Stdio::null());
            if case.public {
                command.arg("-pubin");
            }
            let output = command
                .output()
                .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
            let loaded = output
                .status
                .success()
                .then(|| fixtures.which(&output.stdout, case.public));
            let expected = case.oracle.map(Some);
            if loaded != expected {
                differences.push(format!(
                    "{}: {} (case-{index}.pem): {loaded:?}, recorded {expected:?}",
                    oracle.version, case.name
                ));
            }
        }
        eprintln!("{}: {} PEM key files read", oracle.version, cases.len());
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
