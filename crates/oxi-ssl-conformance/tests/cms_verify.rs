//! Verification against both oracles' `openssl cms -verify` verdicts on
//! every message `scripts/cms-fixtures.sh` wrote (`cms/verdicts.tsv`):
//! each run's arguments become [`VerifyOptions`], and oxi-ssl must pass
//! the runs the oracle passes and fail the others with the oracle's
//! outcome, but for the runs `DIFFERENCES` and `REFUSED` list with the
//! rule behind oxi-ssl's answer.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use oxi_ssl::cms::{ContentFailure, ContentInfo, Error, VerifyOptions};
use oxi_ssl::x509::{Certificate, Purpose, TrustStore, date_time_from_unix};
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// Runs where an oracle's verdict differs from oxi-ssl's: the version, a
/// part of the message's path, the oracle's failure, and the rule. oxi-ssl
/// passes each of these.
const DIFFERENCES: &[(&str, &str, &str, &str)] = &[(
    "4.1.1",
    "noattr.der",
    "no content | content verify error",
    "RFC 5652 section 5.4, RFC 8419 section 3, RFC 9882 section 3.3 and RFC 9814 section 4: without signed attributes an EdDSA, ML-DSA or SLH-DSA signature covers the eContent, which the message carries; 4.1.1 verifies the same signature over detached content but loses attached content when the scheme signs the message itself",
)];

/// Messages both oracles pass and oxi-ssl refuses, with the reason it
/// gives and the rule: RFC checks OpenSSL leaves out, which an honest
/// signer never fails.
const REFUSED: &[(&str, &str, &str)] = &[
    (
        "crafted/content-type-other.der",
        "attribute error",
        "RFC 5652 section 11.1: the content-type attribute value MUST match the eContentType",
    ),
    (
        "crafted/algorithm-protection-digest.der",
        "attribute error",
        "RFC 6211 section 3.1: the attribute's digestAlgorithm MUST be the SignerInfo's",
    ),
    (
        "crafted/algorithm-protection-signature.der",
        "attribute error",
        "RFC 6211 section 3.1: the attribute's signatureAlgorithm MUST be the SignerInfo's",
    ),
    (
        "crafted/algorithm-protection-mac.der",
        "attribute error",
        "RFC 6211 section 2: in a SignerInfo the attribute names a signatureAlgorithm and no macAlgorithm",
    ),
    (
        "crafted/algorithm-protection-two-values.der",
        "attribute error",
        "RFC 6211 section 2: the attribute MUST have a single value",
    ),
    (
        "crafted/algorithm-protection-unsigned.der",
        "attribute error",
        "RFC 6211 section 2: the attribute MUST NOT be an unsigned attribute",
    ),
];

fn cms_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("cms")
}

/// The file a fixture list names under `dir`: the lists separate a name's
/// components with `/` on every platform.
fn under(dir: &Path, name: &str) -> PathBuf {
    name.split('/')
        .fold(dir.to_path_buf(), |path, part| path.join(part))
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// One run's options, read from its arguments.
struct Run {
    store: TrustStore,
    certificates: Vec<Certificate>,
    content: Option<Vec<u8>>,
    flags: Vec<String>,
    purpose: Option<String>,
    time: i64,
}

fn parse_args(dir: &Path, args: &str) -> Run {
    let mut run = Run {
        store: TrustStore::new(),
        certificates: Vec::new(),
        content: None,
        flags: Vec::new(),
        purpose: None,
        time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0)),
    };
    let mut words = args.split_whitespace();
    while let Some(word) = words.next() {
        let mut value = || words.next().expect("an option's value").to_owned();
        match word {
            "-CAfile" => {
                run.store
                    .add_pem(&read(&under(dir, &value())))
                    .expect("CAfile");
            }
            "-certfile" => {
                run.certificates.extend(
                    Certificate::from_pem_all(&read(&under(dir, &value()))).expect("certfile"),
                );
            }
            "-content" => run.content = Some(read(&under(dir, &value()))),
            "-attime" => run.time = value().parse().expect("attime"),
            "-purpose" => run.purpose = Some(value()),
            flag => run.flags.push(flag.to_owned()),
        }
    }
    run
}

fn verify(message: &ContentInfo, run: &Run) -> Result<(), Error> {
    let signed = message.signed_data().ok_or(Error::WrongContentType)?;
    let mut options = VerifyOptions::new(date_time_from_unix(run.time).expect("time"));
    options.content = run.content.as_deref();
    options.certificates = &run.certificates;
    if let Some(purpose) = &run.purpose {
        options.path.purpose = Purpose::from_name(purpose);
    }
    for flag in &run.flags {
        match flag.as_str() {
            "-partial_chain" => options.path.partial_chain = true,
            "-noverify" => options.no_verify = true,
            "-nosigs" => options.no_signatures = true,
            "-nointern" => options.no_intern = true,
            "-no_attr_verify" => options.no_attribute_verify = true,
            "-no_content_verify" => options.no_content_verify = true,
            "-cades" => options.signing_certificate = true,
            other => panic!("unknown verify option {other}"),
        }
    }
    signed.verify(&run.store, &options).map(|_| ())
}

/// Whether oxi-ssl's failure is the one the oracle reports in `chain`,
/// its error reasons joined by " | ".
fn same_outcome(error: &Error, chain: &str, version: &str) -> bool {
    let reasons: Vec<&str> = chain.split(" | ").collect();
    let last = reasons.last().copied().unwrap_or_default();
    match error {
        Error::CertificateVerify { error, .. } if version == "4.1.1" => {
            chain == format!("certificate verify error: Verify error: {}", error.text())
        }
        Error::CertificateVerify { .. } => chain.starts_with("certificate verify error: "),
        Error::ContentVerify { cause, .. } => {
            let detail = match cause {
                ContentFailure::MessageDigestUnreadable => "error reading messagedigest attribute",
                ContentFailure::MessageDigestWrongLength => "messagedigest attribute wrong length",
                _ => "verification failure",
            };
            last == "content verify error"
                && reasons.len() >= 2
                && reasons[reasons.len() - 2] == detail
        }
        Error::SignatureFailure { .. } => {
            last == "verification failure" && !chain.contains("content verify error")
        }
        Error::UnsupportedPadding => reasons.contains(&"illegal or unsupported padding mode"),
        other => last == other.reason(),
    }
}

#[test]
fn verification_matches_both_oracles() {
    for version in VERSIONS {
        let dir = cms_dir(version);
        let verdicts = fs::read_to_string(dir.join("verdicts.tsv")).expect("verdicts");
        let (mut runs, mut differences) = (0, 0);
        let mut failures = Vec::new();
        for line in verdicts.lines() {
            let mut fields = line.split('\t');
            let (Some(name), Some(args), Some(verdict)) =
                (fields.next(), fields.next(), fields.next())
            else {
                panic!("bad verdict line: {line}");
            };
            let chain = fields.next().unwrap_or_default();
            let bytes = read(&under(&dir, name));
            let message = if name.ends_with(".pem") {
                ContentInfo::from_pem(&bytes)
            } else {
                ContentInfo::from_ber(&bytes)
            }
            .unwrap_or_else(|error| panic!("{version} {name}: {error}"));
            let run = parse_args(&dir, args);
            let result = verify(&message, &run);
            runs += 1;
            let difference = DIFFERENCES.iter().find(|(v, part, oracle, _)| {
                *v == version && name.contains(part) && chain == *oracle
            });
            // A message REFUSED lists must be refused whenever the
            // attributes are checked.
            let refused = REFUSED
                .iter()
                .find(|(file, _, _)| *file == name)
                .filter(|_| {
                    !run.flags
                        .iter()
                        .any(|flag| flag == "-nosigs" || flag == "-no_attr_verify")
                });
            let agrees = match (&result, verdict) {
                (Ok(()), "OK") => refused.is_none(),
                (Ok(()), _) if difference.is_some() => {
                    differences += 1;
                    true
                }
                (Err(error), "FAIL") => same_outcome(error, chain, version),
                (Err(error), "OK")
                    if refused.is_some_and(|(_, reason, _)| error.reason() == *reason) =>
                {
                    differences += 1;
                    true
                }
                _ => false,
            };
            if !agrees {
                failures.push(format!(
                    "{version} {name} [{args}]: oracle {verdict} {chain}; oxi-ssl {result:?}"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{} disagreements:\n{}",
            failures.len(),
            failures.join("\n")
        );
        eprintln!("{version}: {runs} verify runs agree, {differences} of them listed differences");
    }
}
