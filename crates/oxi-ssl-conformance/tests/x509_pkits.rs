//! The NIST Public Key Interoperability Test Suite (PKITS, 2011 edition),
//! every section 4 test, through oxi-ssl and live through each `openssl
//! verify` oracle from `oracles()`.
//!
//! `vectors/pkits/` holds the cases `scripts/x509-pkits.py` reads from
//! PKITS.pdf and the certificates and CRLs they name. Each case is verified
//! at 2026-06-01 with every certificate's revocation checked (`-crl_check_all
//! -extended_crl -use_deltas`), policies processed from the case's
//! initial-policy-set (anyPolicy unless it says, which the oracles take as
//! `-policy 2.5.29.32.0`), and its explicit-policy, policy-mapping-inhibit
//! and any-policy-inhibit inputs. Under `--nocapture` one line per case
//! gives the expected result and each verdict, and the totals by section.
//! Every case where oxi-ssl differs from PKITS sits in `DIFFERENCES` with
//! its rule; the oracles' counts are printed, never asserted.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::x509::{
    Certificate, CertificateRevocationList, CrlCheck, TrustStore, VerifyOptions,
    date_time_from_unix, verify,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::{self, Record};
use oxi_ssl_conformance::{Oracle, oracles};

const AT: i64 = 1_780_272_000;
const THREADS: usize = 4;

/// Cases where oxi-ssl's verdict differs from PKITS's expected result: the
/// case and the rule behind oxi-ssl's.
const DIFFERENCES: &[(&str, &str)] = &[
    (
        "4.1.4",
        "DSA: oxi-ssl verifies no DSA signature (the brief's key types are ML-DSA, SLH-DSA, EdDSA, ECDSA and RSA); revocation runs before the signatures, so the path fails first on the DSA CA's CRL, whose signature cannot be checked (8)",
    ),
    (
        "4.1.5",
        "DSA, as 4.1.4: error 8 on the DSA CA's CRL; DSA parameter inheritance is not implemented",
    ),
    (
        "4.14.30",
        "the indirect CRL's issuer is covered only by the indirect CRL it signs itself; RFC 5280 section 6.3.3 (f) has the CRL issuer's path validated but does not forbid that CRL from covering it, and PKITS calls the case valid; oxi-ssl validates the issuer's path without indirect CRLs to match both oracles, which leave the issuer's certificate with no CRL (3) and the CRL path invalid (54), and refusing fails closed",
    ),
];

struct Case {
    id: String,
    name: String,
    valid: bool,
    explicit: bool,
    inhibit_mapping: bool,
    inhibit_any: bool,
    policies: Option<Vec<String>>,
    certs: Vec<String>,
    crls: Vec<String>,
}

fn list(record: &Record, key: &str) -> Vec<String> {
    record
        .get(key)
        .map(|value| value.split(',').map(str::to_string).collect())
        .unwrap_or_default()
}

fn cases() -> Vec<Case> {
    kat::load("pkits/cases.kat")
        .expect("pkits/cases.kat")
        .iter()
        .map(|record| Case {
            id: record.get("id").expect("id").to_string(),
            name: record.get("name").expect("name").to_string(),
            valid: record.get("expected") == Some("valid"),
            explicit: record.get("explicit_policy").is_some(),
            inhibit_mapping: record.get("inhibit_mapping").is_some(),
            inhibit_any: record.get("inhibit_any").is_some(),
            policies: record.get("policies").map(|_| list(record, "policies")),
            certs: list(record, "certs"),
            crls: list(record, "crls"),
        })
        .collect()
}

fn files() -> BTreeMap<String, Vec<u8>> {
    kat::load("pkits/files.kat")
        .expect("pkits/files.kat")
        .iter()
        .map(|record| {
            (
                record.get("name").expect("name").to_string(),
                record.bytes("der").expect("der"),
            )
        })
        .collect()
}

fn oxi(case: &Case, files: &BTreeMap<String, Vec<u8>>) -> Result<(), u32> {
    let certificate = |name: &String| Certificate::from_der(&files[name]).expect("certificate");
    let (anchor, rest) = case.certs.split_first().expect("anchor");
    let (target, intermediates) = rest.split_last().expect("target");
    let mut store = TrustStore::new();
    for name in &case.crls {
        let crl = CertificateRevocationList::from_der(&files[name])
            .unwrap_or_else(|err| panic!("{}: {name}: {err}", case.id));
        store.add_crl(crl);
    }
    store.add(certificate(anchor));
    let intermediates: Vec<Certificate> = intermediates.iter().map(certificate).collect();
    let mut options = VerifyOptions::new(date_time_from_unix(AT).expect("time"));
    options.crl_check = CrlCheck::All;
    options.extended_crl = true;
    options.use_deltas = true;
    options.explicit_policy = case.explicit;
    options.inhibit_policy_mapping = case.inhibit_mapping;
    options.inhibit_any_policy = case.inhibit_any;
    if let Some(policies) = &case.policies {
        options.initial_policies = policies
            .iter()
            .map(|oid| oid.parse::<ObjectIdentifier>().expect("policy"))
            .collect();
    }
    verify(&certificate(target), &intermediates, &store, &options)
        .map(|_| ())
        .map_err(|err| err.code())
}

/// The oracle's verdict: `Ok` or the first error number.
fn oracle_verdict(oracle: &Oracle, case: &Case, dir: &Path) -> Result<(), u32> {
    let pem = |name: &String, kind: &str| -> String {
        let out = format!("{name}.pem");
        let status = oracle
            .command()
            .args([kind, "-inform", "DER", "-in", name, "-out", &out])
            .current_dir(dir)
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(std::process::Stdio::null())
            .output_in_time()
            .expect("convert");
        assert!(status.status.success(), "{}: {name}", case.id);
        out
    };
    let (anchor, rest) = case.certs.split_first().expect("anchor");
    let (target, intermediates) = rest.split_last().expect("target");
    let mut args: Vec<String> = vec![
        "verify".into(),
        "-attime".into(),
        AT.to_string(),
        "-crl_check_all".into(),
        "-extended_crl".into(),
        "-use_deltas".into(),
        "-policy_check".into(),
        "-no-CApath".into(),
        "-no-CAstore".into(),
        "-CAfile".into(),
        pem(anchor, "x509"),
    ];
    for name in intermediates {
        args.extend(["-untrusted".into(), pem(name, "x509")]);
    }
    for name in &case.crls {
        args.extend(["-CRLfile".into(), pem(name, "crl")]);
    }
    match &case.policies {
        Some(policies) => {
            for policy in policies {
                args.extend(["-policy".into(), policy.clone()]);
            }
        }
        None => args.extend(["-policy".into(), "2.5.29.32.0".into()]),
    }
    for (set, flag) in [
        (case.explicit, "-explicit_policy"),
        (case.inhibit_mapping, "-inhibit_map"),
        (case.inhibit_any, "-inhibit_any"),
    ] {
        if set {
            args.push(flag.into());
        }
    }
    args.push(pem(target, "x509"));
    let output = oracle
        .command()
        .args(&args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(std::process::Stdio::null())
        .output_in_time()
        .expect("verify");
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    if output.status.success() && text.contains(": OK") {
        return Ok(());
    }
    let code = text
        .lines()
        .find_map(|line| line.strip_prefix("error ")?.split(' ').next()?.parse().ok())
        .unwrap_or(0);
    Err(code)
}

fn show(verdict: Result<(), u32>) -> String {
    match verdict {
        Ok(()) => "OK".into(),
        Err(code) => format!("error {code}"),
    }
}

fn section(id: &str) -> String {
    id.splitn(3, '.').take(2).collect::<Vec<_>>().join(".")
}

#[test]
fn pkits_against_expected_results() {
    let cases = cases();
    let files = files();
    assert_eq!(cases.len(), 247, "cases from PKITS.pdf");
    let ours: Vec<Result<(), u32>> = cases.iter().map(|case| oxi(case, &files)).collect();
    let all = oracles();
    let mut columns: Vec<Vec<Option<Result<(), u32>>>> = Vec::new();
    for oracle in &all {
        let (major, minor, patch) = oracle.release;
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("x509_pkits/{major}.{minor}.{patch}"));
        let results = Mutex::new(vec![None; cases.len()]);
        let next = Mutex::new(0usize);
        thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    loop {
                        let index = {
                            let mut next = next.lock().expect("lock");
                            let index = *next;
                            *next += 1;
                            index
                        };
                        let Some(case) = cases.get(index) else {
                            break;
                        };
                        let dir = root.join(&case.id);
                        fs::create_dir_all(&dir).expect("dir");
                        for name in case.certs.iter().chain(&case.crls) {
                            fs::write(dir.join(name), &files[name]).expect("write");
                        }
                        let verdict = oracle_verdict(oracle, case, &dir);
                        results.lock().expect("lock")[index] = Some(verdict);
                    }
                });
            }
        });
        columns.push(results.into_inner().expect("results"));
    }
    let mut totals: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut unexplained = Vec::new();
    let mut used = vec![false; DIFFERENCES.len()];
    for (index, case) in cases.iter().enumerate() {
        let expected = case.valid;
        let mut line = format!(
            "{}\t{}\t{}\toxi-ssl {}",
            case.id,
            case.name,
            if expected { "valid" } else { "invalid" },
            show(ours[index])
        );
        let entry = totals
            .entry(section(&case.id))
            .or_insert_with(|| vec![0; 2 + 2 * all.len()]);
        entry[0] += 1;
        if ours[index].is_ok() == expected {
            entry[1] += 1;
        } else {
            match DIFFERENCES.iter().position(|(id, _)| *id == case.id) {
                Some(at) => used[at] = true,
                None => unexplained.push(format!(
                    "{}: expected {}, oxi-ssl {}",
                    case.id,
                    if expected { "valid" } else { "invalid" },
                    show(ours[index])
                )),
            }
        }
        for (column, oracle) in columns.iter().zip(&all) {
            if let Some(verdict) = column[index] {
                line.push_str(&format!("\t{} {}", oracle.release.0, show(verdict)));
            }
        }
        for (n, column) in columns.iter().enumerate() {
            if let Some(verdict) = column[index] {
                entry[2 + 2 * n] += 1;
                if verdict.is_ok() == expected {
                    entry[3 + 2 * n] += 1;
                }
            }
        }
        println!("{line}");
    }
    let mut sum = vec![0; 2 + 2 * all.len()];
    for (name, counts) in &totals {
        let mut line = format!("{name}: oxi-ssl {}/{}", counts[1], counts[0]);
        for (n, oracle) in all.iter().enumerate() {
            let (major, minor, patch) = oracle.release;
            line.push_str(&format!(
                ", {major}.{minor}.{patch} {}/{}",
                counts[3 + 2 * n],
                counts[2 + 2 * n]
            ));
        }
        eprintln!("{line}");
        for (total, count) in sum.iter_mut().zip(counts) {
            *total += count;
        }
    }
    let mut line = format!("all: oxi-ssl {}/{}", sum[1], sum[0]);
    for (n, oracle) in all.iter().enumerate() {
        let (major, minor, patch) = oracle.release;
        line.push_str(&format!(
            ", {major}.{minor}.{patch} {}/{}",
            sum[3 + 2 * n],
            sum[2 + 2 * n]
        ));
    }
    eprintln!("{line}");
    if all.is_empty() {
        eprintln!("SKIP pkits oracle columns: no oracle");
    }
    for line in &unexplained {
        eprintln!("unexplained: {line}");
    }
    let stale: Vec<_> = DIFFERENCES
        .iter()
        .zip(&used)
        .filter(|(_, used)| !**used)
        .map(|(d, _)| d.0)
        .collect();
    assert!(unexplained.is_empty(), "{} unexplained", unexplained.len());
    assert!(
        stale.is_empty(),
        "differences that no longer occur: {stale:?}"
    );
}
