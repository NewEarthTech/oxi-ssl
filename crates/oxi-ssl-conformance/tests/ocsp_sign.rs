//! Responses oxi-ssl builds and signs: every `openssl ocsp -index`
//! response of the fixtures answered again by [`Responder`] from the same
//! index, request, key, and time (read back from the oracle's response,
//! the test seam: nothing here reads a clock), equal to the oracle's bytes
//! wherever its signature is deterministic; and responses signed with
//! every key family, verified by both oracles with the status they print.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oxi_ssl::asn1::{DateTime, GeneralizedTime, Writer};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::ocsp::{
    BasicResponse, CertStatus, OcspRequest, OcspResponse, Responder, RevocationReason,
    StatusSource, oid,
};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::{Certificate, CrlReason, Extension, SerialNumber};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::oracles;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

const FAMILIES: [&str; 22] = [
    "RSA",
    "RSA-PSS",
    "P-256",
    "P-384",
    "P-521",
    "ED25519",
    "ED448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

fn ocsp_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("ocsp")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn certificate(dir: &Path, name: &str) -> Certificate {
    Certificate::from_pem(&read(&dir.join("certs").join(format!("{name}.pem")))).expect("cert")
}

fn key(dir: &Path, name: &str) -> PrivateKey {
    PrivateKey::from_pem(&read(&dir.join("keys").join(format!("{name}.pem")))).expect("key")
}

/// One line of an `openssl ca` index: a status letter, the serial
/// number's magnitude, and the revocation field.
struct Entry {
    status: char,
    serial: Vec<u8>,
    revocation: String,
}

/// The index as `openssl ocsp -index` 4.1.1 reads it, as far as the
/// fixtures go (docs/research/ocsp-oracle.md, "The responder").
struct Index(Vec<Entry>);

fn hex_bytes(hex: &str) -> Vec<u8> {
    let padded = if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex.to_owned()
    };
    padded
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("hex"), 16).expect("hex"))
        .collect()
}

fn utc(text: &str) -> DateTime {
    let digits = |range: std::ops::Range<usize>| -> u8 { text[range].parse().expect("time") };
    let year = 2000 + u16::from(digits(0..2));
    DateTime::new(
        year,
        digits(2..4),
        digits(4..6),
        digits(6..8),
        digits(8..10),
        digits(10..12),
    )
    .expect("time")
}

fn generalized(text: &str) -> DateTime {
    utc(&text[2..])
}

impl Index {
    fn read(path: &Path) -> Self {
        let text = fs::read_to_string(path).expect("index");
        Self(
            text.lines()
                .map(|line| {
                    let fields: Vec<&str> = line.split('\t').collect();
                    Entry {
                        status: fields[0].chars().next().expect("status"),
                        serial: hex_bytes(fields[3]),
                        revocation: fields[2].to_owned(),
                    }
                })
                .collect(),
        )
    }
}

impl StatusSource for Index {
    fn status(
        &self,
        _ca: &Certificate,
        serial: &SerialNumber,
    ) -> Option<(CertStatus, Vec<Extension>)> {
        let magnitude = match serial.as_bytes() {
            [0, rest @ ..] if !rest.is_empty() => rest,
            all => all,
        };
        let Some(entry) = self.0.iter().find(|entry| entry.serial == magnitude) else {
            return Some((CertStatus::Unknown, Vec::new()));
        };
        match entry.status {
            'V' => Some((CertStatus::Good, Vec::new())),
            'R' => {
                let mut parts = entry.revocation.split(',');
                let time = utc(parts.next().expect("revocation time"));
                let mut extensions = Vec::new();
                let reason = match parts.next() {
                    Some("unspecified") => Some(CrlReason::Unspecified),
                    Some("keyCompromise") => Some(CrlReason::KeyCompromise),
                    Some("CACompromise") => Some(CrlReason::CaCompromise),
                    Some("affiliationChanged") => Some(CrlReason::AffiliationChanged),
                    Some("superseded") => Some(CrlReason::Superseded),
                    Some("cessationOfOperation") => Some(CrlReason::CessationOfOperation),
                    Some("certificateHold") => Some(CrlReason::CertificateHold),
                    Some("removeFromCRL") => Some(CrlReason::RemoveFromCrl),
                    Some("CAkeyTime") => {
                        let mut writer = Writer::new();
                        writer.write(&GeneralizedTime::new(generalized(
                            parts.next().expect("CAkeyTime's time"),
                        )));
                        extensions.push(
                            Extension::new(oid::INVALIDITY_DATE, false, writer.into_vec())
                                .expect("invalidity date"),
                        );
                        Some(CrlReason::CaCompromise)
                    }
                    _ => None,
                };
                Some((
                    CertStatus::Revoked {
                        time,
                        reason: reason.map(RevocationReason::Named),
                    },
                    extensions,
                ))
            }
            _ => None,
        }
    }
}

/// An `-index` response of the fixtures: its name, the request it
/// answers, the CA, the signer, and what sets the responder up.
struct Case {
    name: &'static str,
    request: &'static str,
    ca: &'static str,
    signer: &'static str,
    by_key: bool,
    certificates: &'static [&'static str],
    next_update_days: Option<u64>,
}

const fn case(name: &'static str, request: &'static str, signer: &'static str) -> Case {
    Case {
        name,
        request,
        ca: "ca",
        signer,
        by_key: false,
        certificates: &["SIGNER"],
        next_update_days: None,
    }
}

const CASES: &[Case] = &[
    case("ca", "three", "ca"),
    Case {
        by_key: true,
        ..case("ca-key", "three", "ca")
    },
    case("ca-nonce", "plain", "ca"),
    case("ca-no-nonce", "no-nonce", "ca"),
    case("all", "all", "ca"),
    case("deleg", "three", "resp-ED25519"),
    Case {
        by_key: true,
        ..case("deleg-key", "three", "resp-ED25519")
    },
    Case {
        certificates: &[],
        ..case("deleg-nocerts", "three", "resp-ED25519")
    },
    Case {
        certificates: &["SIGNER", "int"],
        ..case("deleg-rother", "three", "resp-ED25519")
    },
    case("noeku", "three", "noeku"),
    case("anyeku", "three", "anyeku"),
    case("nocheck", "three", "nocheck"),
    case("other", "three", "other"),
    case("sha256", "sha256", "ca"),
    case("sha512", "sha512", "ca"),
    Case {
        next_update_days: Some(3650),
        ..case("ndays", "three", "ca")
    },
    case("mixed", "mixed", "ca"),
    case("expired", "expired", "ca"),
    case("signed", "signed", "ca"),
    Case {
        ca: "int",
        certificates: &["SIGNER", "int"],
        ..case("int-resp", "int", "int-resp")
    },
    Case {
        ca: "int",
        certificates: &["SIGNER", "int"],
        ..case("int-nocheck", "int", "int-nocheck")
    },
    Case {
        ca: "int",
        certificates: &[],
        ..case("int-resp-nocerts", "int", "int-resp")
    },
    Case {
        ca: "int",
        ..case("int-twin", "int", "int-twin")
    },
    Case {
        ca: "int",
        certificates: &["SIGNER", "int-twin"],
        ..case("int-twin-deleg", "int", "int-twin-deleg")
    },
];

/// The response `case` gets from oxi-ssl at the time of `theirs`.
fn answer(dir: &Path, case: &Case, family: Option<&str>, theirs: &BasicResponse) -> OcspResponse {
    let index = Index::read(&dir.join("inputs").join("index.txt"));
    let ca = [certificate(dir, case.ca)];
    let signer_name = family.map_or(case.signer.to_owned(), |f| format!("resp-{f}"));
    let signer = certificate(dir, &signer_name);
    let signer_key = key(dir, &signer_name);
    let certificates = case
        .certificates
        .iter()
        .map(|name| match *name {
            "SIGNER" => signer.clone(),
            other => certificate(dir, other),
        })
        .collect();
    let mut responder = Responder::new(&ca, &signer, &signer_key)
        .expect("responder")
        .certificates(certificates);
    if case.by_key {
        responder = responder.by_key();
    }
    if let Some(days) = case.next_update_days {
        responder = responder.next_update_after(days * 86_400);
    }
    let request = OcspRequest::from_der(&read(
        &dir.join("requests").join(format!("{}.der", case.request)),
    ))
    .expect("request");
    let now = theirs.produced_at();
    if family.is_some_and(|f| f.starts_with("RSA")) {
        responder
            .respond(&request, &index, now, &mut SystemRng)
            .expect("respond")
    } else {
        responder
            .respond_deterministic(&request, &index, now)
            .expect("respond")
    }
}

#[test]
fn responses_equal_the_oracles_wherever_signing_is_deterministic() {
    let mut equal = 0;
    for version in VERSIONS {
        let dir = ocsp_dir(version);
        let responses = dir.join("responses");
        for case in CASES {
            let theirs = read(&responses.join(format!("{}.der", case.name)));
            let parsed = OcspResponse::from_der(&theirs).expect("oracle's response");
            let ours = answer(&dir, case, None, parsed.basic().expect("basic"));
            assert_eq!(ours.to_der(), theirs, "{version} {}", case.name);
            equal += 1;
        }
        for family in FAMILIES {
            let case = case("family", "no-nonce", "");
            let path = responses.join("family").join(format!("{family}.der"));
            let theirs = read(&path);
            let parsed = OcspResponse::from_der(&theirs).expect("oracle's response");
            let their_basic = parsed.basic().expect("basic");
            let ours = answer(&dir, &case, Some(family), their_basic);
            if family == "RSA-PSS" {
                // A PSS salt is drawn: all but the signature matches, and
                // each side's signature verifies.
                let basic = ours.basic().expect("basic");
                assert_eq!(basic.signed_data(), their_basic.signed_data());
                assert_eq!(
                    basic.signature_algorithm(),
                    their_basic.signature_algorithm()
                );
                let key = certificate(&dir, "resp-RSA-PSS").public_key().expect("key");
                basic.verify_signature(&key).expect("ours");
                their_basic.verify_signature(&key).expect("theirs");
            } else {
                assert_eq!(ours.to_der(), theirs, "{version} {family}");
                equal += 1;
            }
        }
        // -rcid writes serial number 0 into every CertID it hashes again;
        // oxi-ssl keeps the request's serial number (RFC 6960 4.1.1).
        let rcid = OcspResponse::from_der(&read(&responses.join("rcid256.der"))).expect("rcid");
        let rcid = rcid.basic().expect("basic");
        let ca = certificate(&dir, "ca");
        let index = Index::read(&dir.join("inputs").join("index.txt"));
        let request =
            OcspRequest::from_der(&read(&dir.join("requests").join("three.der"))).expect("req");
        let ours = Responder::new(std::slice::from_ref(&ca), &ca, &key(&dir, "ca"))
            .expect("responder")
            .cert_id_digest(Digest::Sha256)
            .respond_deterministic(&request, &index, rcid.produced_at())
            .expect("respond");
        let ours = ours.basic().expect("basic");
        for (mine, theirs) in ours.responses().iter().zip(rcid.responses()) {
            assert_eq!(theirs.cert_id().serial_number().as_bytes(), [0]);
            assert_eq!(
                mine.cert_id().issuer_name_hash(),
                theirs.cert_id().issuer_name_hash()
            );
            assert_eq!(
                mine.cert_id().issuer_key_hash(),
                theirs.cert_id().issuer_key_hash()
            );
            assert_ne!(mine.cert_id().serial_number().as_bytes(), [0]);
        }
    }
    eprintln!("{equal} responses equal to the oracles' bytes");
}

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::create_dir_all(&dir).expect("work dir");
    dir
}

#[test]
fn both_oracles_verify_what_oxi_ssl_signs() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no oracle");
        return;
    }
    let dir = ocsp_dir("4.1.1");
    let work = workdir("ocsp-sign");
    let ca_file = dir.join("certs").join("ca.pem");
    let three = case("three", "three", "ca");
    let theirs = OcspResponse::from_der(&read(&dir.join("responses").join("ca.der")))
        .expect("oracle's response");
    let mut responses = Vec::new();
    for family in FAMILIES {
        let ours = {
            let index = Index::read(&dir.join("inputs").join("index.txt"));
            let ca = [certificate(&dir, "ca")];
            let signer = certificate(&dir, &format!("resp-{family}"));
            let signer_key = key(&dir, &format!("resp-{family}"));
            let request = OcspRequest::from_der(&read(&dir.join("requests").join("three.der")))
                .expect("request");
            Responder::new(&ca, &signer, &signer_key)
                .expect("responder")
                .respond(
                    &request,
                    &index,
                    theirs.basic().expect("basic").produced_at(),
                    &mut SystemRng,
                )
                .expect("respond")
        };
        responses.push((family.to_owned(), ours));
    }
    responses.push((
        "ca-key".to_owned(),
        answer(
            &dir,
            &Case {
                by_key: true,
                ..three
            },
            None,
            theirs.basic().expect("basic"),
        ),
    ));
    let mut runs = 0;
    for oracle in &oracles {
        for (name, response) in &responses {
            let path = work.join(format!("{name}.der"));
            fs::write(&path, response.to_der()).expect("write");
            let leaf = |n: &str| dir.join("certs").join(format!("leaf{n}.pem"));
            let output = Command::new(&oracle.path)
                .arg("ocsp")
                .arg("-respin")
                .arg(&path)
                .arg("-CAfile")
                .arg(&ca_file)
                .arg("-issuer")
                .arg(&ca_file)
                .args(["-no_nonce", "-cert"])
                .arg(leaf("16"))
                .arg("-cert")
                .arg(leaf("17"))
                .arg("-cert")
                .arg(leaf("18"))
                .env("OPENSSL_CONF", "/dev/null")
                .stdin(Stdio::null())
                .output()
                .expect("oracle runs");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let statuses: Vec<&str> = stdout
                .lines()
                .filter(|line| !line.starts_with('\t') || line.starts_with("\tReason: "))
                .filter_map(|line| line.rsplit(": ").next())
                .collect();
            assert!(
                output.status.success() && stderr.contains("Response verify OK"),
                "{} refuses {name}: {stderr}",
                oracle.version
            );
            assert_eq!(
                statuses,
                ["good", "revoked", "keyCompromise", "unknown"],
                "{} {name}: {stdout}",
                oracle.version
            );
            runs += 1;
        }
    }
    eprintln!("{runs} oracle verifications of oxi-ssl's responses");
}
