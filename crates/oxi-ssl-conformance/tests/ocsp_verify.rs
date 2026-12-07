//! Both oracles' `openssl ocsp -respin` verdicts on every response
//! `scripts/ocsp-fixtures.sh` wrote (`ocsp/verdicts.tsv`), replayed with
//! oxi-ssl: each run's arguments become [`VerifyOptions`] and a
//! [`StatusCheck`], and the command's flow is followed as the oracle runs
//! it (docs/research/ocsp-oracle.md): the nonce first, then verification,
//! tried again with the `-issuer` certificates when it fails, then each
//! certificate's status. oxi-ssl must reach the oracle's verdict, fail
//! for the oracle's reasons, and print the oracle's status lines. A false
//! accept, a response oxi-ssl verifies that the oracle refuses, fails the
//! test whatever else agrees.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::ocsp::{
    BasicResponse, CertId, CertStatus, Error, NonceCheck, OcspRequest, OcspResponse,
    RevocationReason, SingleResponse, Status, StatusCheck, VerifyOptions, check_nonce,
    ocsp_signing_anchors,
};
use oxi_ssl::x509::{
    Certificate, CrlCheck, CrlReason, Purpose, SerialNumber, TrustStore, date_time_from_unix,
};
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

fn ocsp_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("ocsp")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0))
}

/// One run's options, read from its arguments.
#[derive(Default)]
struct Run {
    store: TrustStore,
    anchors: Vec<Certificate>,
    others: Vec<Certificate>,
    issuers: Vec<Certificate>,
    ids: Vec<(String, CertId)>,
    request: Option<OcspRequest>,
    flags: Vec<String>,
    attime: Option<i64>,
    purpose: Option<String>,
    validity_period: u64,
    status_age: Option<u64>,
}

fn parse_args(dir: &Path, args: &str) -> Run {
    let mut run = Run {
        validity_period: 300,
        ..Run::default()
    };
    let mut digest = Digest::Sha1;
    let mut issuer: Option<Certificate> = None;
    let mut words = args.split_whitespace();
    while let Some(word) = words.next() {
        let mut value = || words.next().expect("an option's value").to_owned();
        match word {
            "-CAfile" => {
                let text = read(&dir.join(value()));
                run.store.add_pem(&text).expect("CAfile");
                run.anchors
                    .extend(ocsp_signing_anchors(&text).expect("trust settings"));
            }
            "-verify_other" => {
                run.others =
                    Certificate::from_pem_all(&read(&dir.join(value()))).expect("verify_other");
            }
            "-VAfile" => {
                run.others = Certificate::from_pem_all(&read(&dir.join(value()))).expect("VAfile");
                run.flags.push("-trust_other".into());
            }
            "-issuer" => {
                let certificate = Certificate::from_pem(&read(&dir.join(value()))).expect("issuer");
                run.issuers.push(certificate.clone());
                issuer = Some(certificate);
            }
            "-cert" => {
                let name = value();
                let certificate = Certificate::from_pem(&read(&dir.join(&name))).expect("cert");
                let issuer = issuer.as_ref().expect("-issuer first");
                let id = CertId::for_certificate(digest, &certificate, issuer).expect("id");
                run.ids.push((name, id));
            }
            "-serial" => {
                let text = value();
                let number = match text.strip_prefix("0x") {
                    Some(hex) => u64::from_str_radix(hex, 16),
                    None => text.parse(),
                }
                .expect("serial");
                let issuer = issuer.as_ref().expect("-issuer first");
                let id = CertId::new(digest, issuer, &SerialNumber::from(number)).expect("id");
                run.ids.push((text, id));
            }
            "-sha1" => digest = Digest::Sha1,
            "-sha256" => digest = Digest::Sha256,
            "-sha512" => digest = Digest::Sha512,
            "-reqin" => {
                run.request =
                    Some(OcspRequest::from_der(&read(&dir.join(value()))).expect("reqin"));
            }
            "-attime" => run.attime = Some(value().parse().expect("attime")),
            "-purpose" => run.purpose = Some(value()),
            "-validity_period" => run.validity_period = value().parse().expect("period"),
            "-status_age" => run.status_age = Some(value().parse().expect("age")),
            "-no_nonce" => {}
            flag => run.flags.push(flag.to_owned()),
        }
    }
    run
}

impl Run {
    fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }

    fn options<'a>(&'a self, others: &'a [Certificate], now: i64) -> VerifyOptions<'a> {
        let time = date_time_from_unix(self.attime.unwrap_or(now)).expect("time");
        let mut options = VerifyOptions::new(time);
        options.other_certificates = others;
        options.ocsp_signing_anchors = &self.anchors;
        if let Some(purpose) = &self.purpose {
            options.path.purpose = Purpose::from_name(purpose);
        }
        for flag in &self.flags {
            match flag.as_str() {
                "-trust_other" => options.trust_other = true,
                "-no_intern" => options.no_intern = true,
                "-no_signature_verify" => options.no_signature_verify = true,
                "-no_cert_verify" => options.no_cert_verify = true,
                "-no_chain" => options.no_chain = true,
                "-no_cert_checks" => options.no_cert_checks = true,
                "-no_explicit" => options.no_explicit = true,
                "-crl_check" => options.path.crl_check = CrlCheck::Target,
                "-crl_check_all" => options.path.crl_check = CrlCheck::All,
                "-noverify" => {}
                other => panic!("unknown option {other}"),
            }
        }
        options
    }
}

/// The error line the oracle ends a failed verification with, as the
/// script reduces it, for each way oxi-ssl fails; `None` for the
/// failure 4.1.1 reports with no error line.
fn terminal_line(error: &Error, run: &Run) -> Option<String> {
    Some(match error {
        Error::SignerNotFound => "OCSP_basic_verify:signer certificate not found".into(),
        Error::SignatureFailure => "ocsp_verify:signature failure".into(),
        Error::CertificateVerify(error) => format!(
            "ocsp_verify_signer:certificate verify error: Verify error: {}",
            error.text()
        ),
        Error::NoRevocationData => "ocsp_check_ids:response contains no revocation data".into(),
        Error::RootCaNotTrusted if run.has("-no_explicit") => return None,
        Error::RootCaNotTrusted => "OCSP_basic_verify:root ca not trusted".into(),
        other => format!("unmapped: {other:?}"),
    })
}

/// Whether an oracle error line ends a verification attempt.
fn is_terminal(line: &str) -> bool {
    [
        "OCSP_basic_verify:signer certificate not found",
        "ocsp_verify:signature failure",
        "ocsp_verify_signer:certificate verify error",
        "ocsp_check_ids:",
        "OCSP_basic_verify:root ca not trusted",
    ]
    .iter()
    .any(|start| line.starts_with(start))
}

fn reason_name(reason: RevocationReason) -> &'static str {
    match reason {
        RevocationReason::Named(reason) => match reason {
            CrlReason::Unspecified => "unspecified",
            CrlReason::KeyCompromise => "keyCompromise",
            CrlReason::CaCompromise => "cACompromise",
            CrlReason::AffiliationChanged => "affiliationChanged",
            CrlReason::Superseded => "superseded",
            CrlReason::CessationOfOperation => "cessationOfOperation",
            CrlReason::CertificateHold => "certificateHold",
            CrlReason::RemoveFromCrl => "removeFromCRL",
            CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
            CrlReason::AaCompromise => "aACompromise",
        },
        RevocationReason::Unnamed(_) => "(UNKNOWN)",
    }
}

/// The status lines `openssl ocsp` prints for each certificate asked
/// about, from the response as read.
fn status_lines(basic: &BasicResponse, run: &Run, check: &StatusCheck) -> Vec<String> {
    let mut lines = Vec::new();
    for (label, id) in &run.ids {
        let Some(single) = basic.find(id) else {
            lines.push(format!("{label}: ERROR: No Status found."));
            continue;
        };
        let word = match single.cert_status() {
            CertStatus::Good => "good",
            CertStatus::Revoked { .. } => "revoked",
            CertStatus::Unknown => "unknown",
        };
        match single.check_validity(check) {
            Ok(()) => lines.push(format!("{label}: {word}")),
            Err(error) => {
                lines.push(format!("{label}: WARNING: Status times invalid."));
                lines.push(format!("OCSP_check_validity:{}", error.reason()));
                lines.push(word.into());
            }
        }
        if let CertStatus::Revoked {
            reason: Some(reason),
            ..
        } = single.cert_status()
        {
            lines.push(format!("Reason: {}", reason_name(*reason)));
        }
    }
    lines
}

fn split(text: &str) -> Vec<String> {
    if text.is_empty() {
        Vec::new()
    } else {
        text.split(" | ").map(str::to_owned).collect()
    }
}

/// 3.5.10 prints every validity error after the first; keep the first.
fn first_validity_errors(lines: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in lines {
        let repeated = line.starts_with("OCSP_check_validity:")
            && out
                .last()
                .is_some_and(|last| last.starts_with("OCSP_check_validity:"));
        if !repeated {
            out.push(line);
        }
    }
    out
}

#[derive(Default)]
struct Tally {
    runs: usize,
    accepted: usize,
    refused: usize,
    false_accepts: Vec<String>,
    failures: Vec<String>,
}

fn replay(version: &str, dir: &Path, line: &str, now: i64, tally: &mut Tally) {
    let fields: Vec<&str> = line.split('\t').collect();
    let [file, args, _code, stdout, stderr] = fields[..] else {
        panic!("verdict line {line}");
    };
    tally.runs += 1;
    let run = parse_args(dir, args);
    let stdout = first_validity_errors(split(stdout));
    let stderr = split(stderr);
    let fail = |tally: &mut Tally, what: String| {
        tally
            .failures
            .push(format!("{version} {file} [{args}]: {what}"));
    };
    let response = match OcspResponse::from_der(&read(&dir.join(file))) {
        Ok(response) => response,
        Err(error) => return fail(tally, format!("does not read: {error}")),
    };
    if let Some(first) = stdout.first()
        && first.starts_with("Responder Error:")
    {
        let status = response.status();
        let ours = format!("Responder Error: {} ({})", status.name(), status.code());
        if *first != ours || response.basic().is_ok() {
            fail(tally, format!("oracle {first}, oxi-ssl {ours}"));
        }
        return;
    }
    let basic = match response.basic() {
        Ok(basic) => basic,
        Err(error) => {
            // A basic response that does not read ends the oracle's error
            // stack in ASN1_item_unpack's "decode error".
            let reason = match error {
                Error::Der(_) | Error::X509(_) | Error::InvalidValue => "decode error",
                other => other.reason(),
            };
            if !stderr.iter().any(|l| l.contains(reason)) || reason.is_empty() {
                fail(
                    tally,
                    format!("oxi-ssl refuses ({error}), oracle {stderr:?}"),
                );
            }
            return;
        }
    };
    let noverify = run.has("-noverify");
    if let (Some(request), false) = (&run.request, noverify) {
        let warned = stderr.first().map(String::as_str) == Some("WARNING: no nonce in response");
        match check_nonce(request, basic) {
            Err(Error::NonceMismatch) => {
                if stderr != ["Nonce Verify error"] {
                    fail(tally, format!("nonce mismatch, oracle {stderr:?}"));
                }
                return;
            }
            Ok(check) => {
                if warned != (check == NonceCheck::RequestOnly) {
                    fail(tally, format!("nonce {check:?}, oracle {stderr:?}"));
                }
            }
            Err(error) => return fail(tally, format!("nonce {error}")),
        }
    }
    let check = {
        let mut check = StatusCheck::new(date_time_from_unix(now).expect("now"));
        check.validity_period = run.validity_period;
        check.max_age = run.status_age;
        check
    };
    if !noverify {
        let first = basic.verify(&run.store, &run.options(&run.others, now));
        let second = match &first {
            Err(_) if !run.issuers.is_empty() => {
                Some(basic.verify(&run.store, &run.options(&run.issuers, now)))
            }
            _ => None,
        };
        let accepted = first.is_ok() || second.as_ref().is_some_and(Result::is_ok);
        let oracle_ok = stderr.iter().any(|l| l == "Response verify OK");
        let oracle_failed = stderr.iter().any(|l| l == "Response Verify Failure");
        if accepted {
            tally.accepted += 1;
        } else {
            tally.refused += 1;
        }
        if accepted && !oracle_ok {
            tally
                .false_accepts
                .push(format!("{version} {file} [{args}]: oracle {stderr:?}"));
        }
        if accepted != oracle_ok || accepted == oracle_failed {
            fail(
                tally,
                format!("oxi-ssl {first:?} / {second:?}, oracle {stderr:?}"),
            );
            return;
        }
        if !accepted {
            let ours: Vec<String> = [Some(&first), second.as_ref()]
                .into_iter()
                .flatten()
                .filter_map(|attempt| attempt.as_ref().err())
                .filter_map(|error| terminal_line(error, &run))
                .collect();
            let theirs: Vec<&String> = stderr.iter().filter(|l| is_terminal(l)).collect();
            let agree = ours.len() == theirs.len()
                && ours.iter().zip(&theirs).all(|(ours, theirs)| {
                    if version == "4.1.1" || !ours.starts_with("ocsp_verify_signer") {
                        ours == *theirs
                    } else {
                        theirs.starts_with("ocsp_verify_signer:certificate verify error")
                    }
                });
            if !agree {
                fail(tally, format!("reasons {ours:?}, oracle {theirs:?}"));
            }
        }
        if let Ok(verified) = &first {
            for (_, id) in &run.ids {
                let typed = verified.status(id, &check);
                let single = basic.find(id);
                let valid = single.is_some_and(|s| s.check_validity(&check).is_ok());
                let consistent = match (typed, single.map(|s| s.cert_status())) {
                    (Ok(Status::Good), Some(CertStatus::Good))
                    | (Ok(Status::Unknown), Some(CertStatus::Unknown))
                    | (Ok(Status::Revoked { .. }), Some(CertStatus::Revoked { .. })) => valid,
                    (Err(_), _) => !valid,
                    _ => false,
                };
                if !consistent {
                    fail(tally, "typed status disagrees with the raw one".into());
                }
            }
        }
    }
    let ours = status_lines(basic, &run, &check);
    if ours != stdout {
        fail(tally, format!("statuses {ours:?}, oracle {stdout:?}"));
    }
}

#[test]
fn verification_and_status_match_both_oracles() {
    let mut total = 0;
    for version in VERSIONS {
        let dir = ocsp_dir(version);
        let verdicts = fs::read_to_string(dir.join("verdicts.tsv")).expect("verdicts");
        let mut tally = Tally::default();
        // Each run replayed now and 400 days on: no verdict may hang on
        // when the fixtures were made (the time windows are fixed dates).
        for later in [0, 400 * 86_400] {
            for line in verdicts.lines() {
                replay(version, &dir, line, now() + later, &mut tally);
            }
        }
        eprintln!(
            "{version}: {} runs, {} verified, {} refused, {} false accepts, {} disagreements",
            tally.runs,
            tally.accepted,
            tally.refused,
            tally.false_accepts.len(),
            tally.failures.len()
        );
        assert!(
            tally.false_accepts.is_empty(),
            "false accepts:\n{}",
            tally.false_accepts.join("\n")
        );
        assert!(
            tally.failures.is_empty(),
            "disagreements:\n{}",
            tally.failures.join("\n")
        );
        total += tally.runs;
    }
    assert!(total >= 2 * 2 * 271);
}

/// The time `seconds` from `now`.
fn at(now: i64, seconds: i64) -> oxi_ssl::asn1::DateTime {
    date_time_from_unix(now + seconds).expect("time")
}

/// The edges of a status's window fall where 4.1.1 puts them, measured by
/// running it within the second each edge names
/// (docs/research/ocsp-oracle.md): thisUpdate may be the validity period
/// ahead and no more, nextUpdate the period behind and no more, and with
/// `-status_age` thisUpdate that old and no older.
#[test]
fn status_windows_end_where_4_1_1_ends_them() {
    let now = 1_800_000_000;
    let ca =
        Certificate::from_pem(&read(&ocsp_dir("4.1.1").join("certs").join("ca.pem"))).expect("ca");
    let id = CertId::new(Digest::Sha1, &ca, &SerialNumber::from(16u64)).expect("id");
    let single = |this: i64, next: Option<i64>| {
        let single = SingleResponse::new(id.clone(), CertStatus::Good, at(now, this));
        match next {
            Some(next) => single.with_next_update(at(now, next)),
            None => single,
        }
    };
    let mut check = StatusCheck::new(at(now, 0));
    assert_eq!(single(300, None).check_validity(&check), Ok(()));
    assert_eq!(
        single(301, None).check_validity(&check),
        Err(Error::StatusNotYetValid)
    );
    assert_eq!(single(-3600, Some(-300)).check_validity(&check), Ok(()));
    assert_eq!(
        single(-3600, Some(-301)).check_validity(&check),
        Err(Error::StatusExpired)
    );
    check.max_age = Some(100);
    assert_eq!(single(-100, None).check_validity(&check), Ok(()));
    assert_eq!(
        single(-101, None).check_validity(&check),
        Err(Error::StatusTooOld)
    );
}

/// A root whose trust settings reject OCSPSigning is no anchor for it,
/// even when they trust it too, as both oracles judge it.
#[test]
fn a_root_that_rejects_ocsp_signing_authorizes_no_responder() {
    for version in VERSIONS {
        let certs = ocsp_dir(version).join("certs");
        let anchors = |name: &str| {
            ocsp_signing_anchors(&read(&certs.join(format!("{name}.pem")))).expect("trust")
        };
        assert_eq!(anchors("ca2-trusted").len(), 1);
        assert!(anchors("ca2-rejected").is_empty());
    }
}
