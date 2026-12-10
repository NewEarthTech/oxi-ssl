//! Revocation checking (RFC 5280 section 6.3) against the verdicts both
//! `openssl verify` oracles recorded on `scripts/x509-crl-fixtures.sh`'s
//! cases (`oracle/<version>/x509-crl/revocation/`), and on the
//! `-crl_check` runs of the path-validation fixtures.
//!
//! Each run's options are mapped onto [`VerifyOptions`], its `-CRLfile`
//! CRLs added to the store before `-CAfile`, `-CAstore` and `-CApath` are
//! read (the order `openssl verify` ranks them in), and
//! [`verify_report_with_lookups`] under [`Continuation::Verify`] gives
//! every error `openssl verify` prints, in order, for each target in turn,
//! all of them against one store and one record of the files opened, as
//! one command verifies them. The whole sequence of `(error, depth)` must
//! match each oracle's, and every error text 4.1.1's, but for the runs
//! `DIFFERENCES` lists with the rule behind oxi-ssl's answer.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::x509::{
    Certificate, Continuation, CrlCheck, Lookups, NoRevocation, Purpose, ReferenceIdentity,
    TrustStore, VerifyEvent, VerifyOptions, date_time_from_unix, verify, verify_report,
    verify_report_with_lookups,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// Runs where an oracle differs from oxi-ssl: the version (or `*`), the
/// case, a word of the arguments, and the rule.
const DIFFERENCES: &[(&str, &str, &str, &str)] = &[
    (
        "3.5.10",
        "revocation/time/no-check-time",
        "-no_check_time",
        "openssl-verification-options(1): -no_check_time suppresses the validity checks of certificates and CRLs, as 4.1.1 does; 3.5.10 still reports the expired CRL (12)",
    ),
    (
        "3.5.10",
        "revocation/issuer/int-anchor",
        "-crl_check_all",
        "4.1.1 checks no trust anchor's revocation, as RFC 5280 section 6.1 starts below the anchor; 3.5.10 checks an anchor that is not self-signed and, with the root's CRL, fails its signature with the anchor's own key (8)",
    ),
    (
        "3.5.10",
        "revocation/issuer/leaf-anchor-no-issuer",
        "-partial_chain",
        "with no certificate to check the CRL's signature, the CRL cannot be used (3), as 4.1.1 says; 3.5.10 takes the target itself for the CRL's issuer and finds its keyUsage without cRLSign (35)",
    ),
    (
        "3.5.10",
        "revocation/issuer/leaf-anchor-issuer-clean",
        "-crl_check_all",
        "4.1.1 checks no trust anchor under -crl_check_all, the target anchored by -partial_chain included; 3.5.10 checks a certificate at depth 1 that the path does not hold (3 at 1)",
    ),
    (
        "3.5.10",
        "revocation/issuer/leaf-anchor-issuer-untrusted",
        "-crl_check_all",
        "4.1.1 checks no trust anchor under -crl_check_all, the target anchored by -partial_chain included; 3.5.10 checks the anchored target and finds it revoked (23)",
    ),
    (
        "3.5.10",
        "revocation/time/at-next-update",
        "-attime 1780272000 ",
        "RFC 5280 section 5.1.2.5: nextUpdate is the date by which the next CRL will be issued, so a CRL is current through that second, as 4.1.1 and the certificate's notAfter rule have it; 3.5.10 calls it expired at that second",
    ),
    (
        "3.5.10",
        "revocation/time/no-check-time-leaf",
        "-no_check_time",
        "openssl-verification-options(1): -no_check_time suppresses the certificates' validity checks too, as 4.1.1 does; 3.5.10 reports the expired leaf (10)",
    ),
    (
        "*",
        "revocation/indirect/malformed",
        "-extended_crl",
        UNDECODABLE_CERTIFICATE_ISSUER,
    ),
    (
        "*",
        "revocation/indirect/newer-ci-undecodable",
        "-extended_crl",
        UNDECODABLE_CERTIFICATE_ISSUER,
    ),
    (
        "*",
        "revocation/capath/der-clean-then-null-params-both-clean",
        "-crl_check",
        "an Ed25519 identifier with NULL parameters, which RFC 8410 forbids, in and outside the TBSCertList: both oracles verify the signature whatever the parameters when the two identifiers match, and pass the leaf on that clean CRL; oxi-ssl reads the CRL and fails its signature (8)",
    ),
    (
        "*",
        "revocation/capath/revoking-then-undecodable-block-in-one-file",
        "-crl_check",
        UNREADABLE_CAPATH_CRL,
    ),
    (
        "*",
        "revocation/capath/clean-then-undecodable",
        "-crl_check",
        UNREADABLE_CAPATH_CRL,
    ),
    (
        "*",
        "revocation/capath/undecodable-then-revoking",
        "-crl_check",
        UNREADABLE_CAPATH_CRL,
    ),
    (
        "3.5.10",
        "revocation/trust/int-anchor-int-revoked-by-root",
        "-crl_check_all",
        TRUST_SETTINGS_ANCHOR_3510,
    ),
    (
        "3.5.10",
        "revocation/trust/int-anchor-plus-root-stored-int-revoked",
        "-crl_check_all",
        TRUST_SETTINGS_ANCHOR_3510,
    ),
    (
        "3.5.10",
        "revocation/anchor/namesake",
        "-partial_chain",
        "the namesake's key does not verify the target and the real issuer is absent, so no CRL can be used (3), as 4.1.1 says, and 4.1.1 checks no trust anchor under -crl_check_all; 3.5.10 takes the target itself for the CRL's issuer and finds its keyUsage without cRLSign (35), under both options",
    ),
    (
        "3.5.10",
        "revocation/anchor/namesake-alone",
        "-partial_chain",
        "as anchor/namesake: 3, and no check under -crl_check_all, as 4.1.1 says; 3.5.10 answers 35 under both options",
    ),
    (
        "3.5.10",
        "revocation/anchor/name-collision",
        "-partial_chain",
        "the other CA named int has another key identifier than the target's authority key identifier, and the target's issuer is absent, so no CRL can be used (3), as 4.1.1 says, and no check under -crl_check_all; 3.5.10 answers 35 under both options, as for anchor/namesake",
    ),
    (
        "3.5.10",
        "revocation/anchor/name-collision-both",
        "-crl_check_all",
        "4.1.1 checks no trust anchor under -crl_check_all, the target anchored by -partial_chain included; 3.5.10 checks the anchored target and finds it revoked (23)",
    ),
    (
        "3.5.10",
        "revocation/anchor/real-and-key-id-copy",
        "-crl_check_all",
        "4.1.1 checks no trust anchor under -crl_check_all, the target anchored by -partial_chain included; 3.5.10 checks the anchored target, whose only CRL the namesake signed, and the real issuer's key does not verify it (8), the answer both oracles give under -crl_check",
    ),
    (
        "*",
        "revocation/capath-hash/crl-issuer-only-in-capath",
        "-extended_crl",
        CRL_ISSUER_IN_CAPATH,
    ),
];

const CRL_ISSUER_IN_CAPATH: &str = "RFC 5280 section 6.3.3 (f): X, the indirect CRL's issuer off the path, is in the trust store under its own name hash, so its own path is validated, and it ends at XR, another trust anchor (54); both oracles do not look X up in the hashed directory and find no CRL to use (3). Both refuse";
const UNDECODABLE_CERTIFICATE_ISSUER: &str = "RFC 5280 section 5.3: a CRL with a critical entry extension that cannot be processed must not be used, so a certificateIssuer that does not decode makes the CRL unusable (36), ranked where both oracles rank it so an older CRL never stands in for it; both oracles let that entry belong to no issuer and use the CRL";
const UNREADABLE_CAPATH_CRL: &str = "a -CApath CRL file that does not read is never skipped, since the CRL it holds might revoke: its issuer gets no CRL (3); both oracles use the blocks of the file before the one that does not decode, and go on to the next file";
const TRUST_SETTINGS_ANCHOR_3510: &str = "a trust anchor that only its trust settings make one is checked under -crl_check_all, and its issuer is not on the path, so no CRL can be used (3), as 4.1.1 says, which with -partial_chain checks no anchor; 3.5.10 checks the root's CRL with the anchor's own key (8), under -partial_chain too";

/// One error line: the number, the depth and the text.
type ErrorLine = (u32, u32, String);

#[derive(Debug)]
struct Run {
    case: String,
    args: Vec<String>,
    /// Every `(error, depth, text)` line, in order; empty for OK.
    errors: Vec<ErrorLine>,
    ok: bool,
}

fn errors(field: &str) -> Vec<ErrorLine> {
    field
        .split(" | ")
        .filter(|line| !line.is_empty())
        .map(|line| {
            let rest = line
                .strip_prefix("error ")
                .unwrap_or_else(|| panic!("{line}"));
            let (code, rest) = rest.split_once(" at ").unwrap_or_else(|| panic!("{line}"));
            let (depth, text) = rest
                .split_once(" depth lookup: ")
                .unwrap_or_else(|| panic!("{line}"));
            (
                code.parse().expect("code"),
                depth.parse().expect("depth"),
                text.trim_end().to_string(),
            )
        })
        .collect()
}

fn load(path: &Path, prefix: &str, keep: impl Fn(&[String]) -> bool) -> Vec<Run> {
    let text = fs::read_to_string(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert!(fields.len() >= 3, "{line}");
            let args: Vec<String> = fields[1].split(' ').map(str::to_string).collect();
            keep(&args).then(|| Run {
                case: format!("{prefix}{}", fields[0]),
                args,
                errors: errors(fields.get(3).copied().unwrap_or_default()),
                ok: fields[2] == "OK",
            })
        })
        .collect()
}

fn runs(version: &str) -> Vec<Run> {
    let root = vectors_dir().join("oracle").join(version);
    let mut runs = load(&root.join("x509-crl/verdicts.tsv"), "", |_| true);
    runs.extend(load(
        &root.join("x509-path/verdicts.tsv"),
        "x509-path/",
        |args| {
            args.iter()
                .any(|arg| arg == "-crl_check" || arg == "-crl_check_all")
                && !args.iter().any(|arg| arg == "-x509_strict")
        },
    ));
    runs
}

fn case_dir(version: &str, case: &str) -> PathBuf {
    let root = vectors_dir().join("oracle").join(version);
    match case.strip_prefix("x509-path/") {
        Some(case) => root.join("x509-path").join(case),
        None => root.join("x509-crl").join(case),
    }
}

fn certificates(path: &Path) -> Vec<Certificate> {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    Certificate::from_pem_all(&bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// What one run verifies, from `openssl verify` arguments run in the case
/// folder `dir`: the targets, in order, the intermediates, the store and
/// the options; `None` when the `-CAfile` does not load, as both oracles
/// refuse one holding a CRL block that does not decode.
fn inputs(
    dir: &Path,
    args: &[String],
) -> Option<(
    Vec<Certificate>,
    Vec<Certificate>,
    TrustStore,
    VerifyOptions,
)> {
    let mut store = TrustStore::new();
    let mut intermediates = Vec::new();
    let mut options = VerifyOptions::new(date_time_from_unix(0).expect("epoch"));
    let mut targets = Vec::new();
    let mut stores = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut value = || iter.next().cloned().unwrap_or_default();
        match arg.as_str() {
            "-CAfile" | "-CAstore" | "-CApath" => stores.push((arg.clone(), value())),
            "-CRLfile" => {
                let path = dir.join(value());
                let bytes = fs::read(&path).expect("CRL file");
                store
                    .add_crl_file_contents(&bytes)
                    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            }
            "-untrusted" => intermediates.extend(certificates(&dir.join(value()))),
            "-attime" => {
                options.time = date_time_from_unix(value().parse().expect("time")).expect("time");
            }
            "-purpose" => options.purpose = Some(Purpose::from_name(&value()).expect("purpose")),
            "-partial_chain" => options.partial_chain = true,
            "-verify_hostname" => options
                .identities
                .push(ReferenceIdentity::dns(&value()).expect("host")),
            "-crl_check" => {
                if options.crl_check == CrlCheck::Off {
                    options.crl_check = CrlCheck::Target;
                }
            }
            "-crl_check_all" => options.crl_check = CrlCheck::All,
            "-use_deltas" => options.use_deltas = true,
            "-extended_crl" => options.extended_crl = true,
            "-no_check_time" => options.no_check_time = true,
            "-ignore_critical" => options.ignore_critical = true,
            "-explicit_policy" => options.explicit_policy = true,
            "-policy_check" | "-no-CApath" | "-no-CAstore" | "-no-CAfile" => {}
            file if !file.starts_with('-') => targets.push(dir.join(file)),
            other => panic!("option {other} has no mapping"),
        }
    }
    stores.sort_by_key(|(option, _)| option == "-CApath");
    for (option, value) in stores {
        if option == "-CAfile" || option == "-CAstore" {
            store.add_ca_file(dir.join(&value)).ok()?;
        } else {
            // A CRL file that does not read leaves its issuer with no CRL;
            // the rest loads, as both oracles go on past it.
            let _ = store.add_ca_path(dir.join(&value));
        }
    }
    let targets = targets
        .iter()
        .map(|target| certificates(target).remove(0))
        .collect();
    Some((targets, intermediates, store, options))
}

/// oxi-ssl's errors on one run, in the case folder `dir`, under
/// `continuation`, every target's in turn, and whether `verify` accepts
/// them all: no errors and no acceptance when the store does not load, as
/// the oracles' load failure is recorded. One target's verdict is also
/// checked against [`verify`]'s.
fn oxi(dir: &Path, args: &[String], continuation: Continuation) -> (Vec<ErrorLine>, bool) {
    let Some((targets, intermediates, store, options)) = inputs(dir, args) else {
        return (Vec::new(), false);
    };
    let mut lookups = Lookups::new();
    let mut errors = Vec::new();
    let mut ok = true;
    for target in &targets {
        let report = verify_report_with_lookups(
            target,
            &intermediates,
            &store,
            &options,
            &NoRevocation,
            continuation,
            &mut lookups,
        );
        errors.extend(report.events().iter().filter_map(|event| match event {
            VerifyEvent::Failed(error) => Some((
                error.code(),
                u32::try_from(error.depth()).expect("depth"),
                error.text().to_string(),
            )),
            VerifyEvent::Passed(_) => None,
        }));
        ok &= report.result().is_ok();
    }
    if let [target] = targets.as_slice() {
        assert_eq!(
            verify(target, &intermediates, &store, &options).is_ok(),
            ok,
            "{}: verify and verify_report_with_lookups disagree",
            dir.display()
        );
    }
    (errors, ok)
}

fn show(errors: &[ErrorLine]) -> String {
    if errors.is_empty() {
        return "OK".into();
    }
    errors
        .iter()
        .map(|(code, depth, _)| format!("{code}@{depth}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn revocation_agrees_with_both_oracles() {
    let mut by_version = BTreeMap::new();
    for version in VERSIONS {
        by_version.insert(version, runs(version));
    }
    let reference = &by_version["4.1.1"];
    let ours: Vec<(Vec<ErrorLine>, bool)> = reference
        .iter()
        .map(|run| {
            oxi(
                &case_dir("4.1.1", &run.case),
                &run.args,
                Continuation::Verify,
            )
        })
        .collect();
    println!("case\targuments\t4.1.1\t3.5.10\toxi-ssl");
    let older = &by_version["3.5.10"];
    for ((run, old), (errors, _)) in reference.iter().zip(older).zip(&ours) {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            run.case,
            run.args.join(" "),
            show(&run.errors),
            show(&old.errors),
            show(errors)
        );
    }
    let mut unexplained = Vec::new();
    let mut texts = Vec::new();
    let mut used = vec![false; DIFFERENCES.len()];
    for version in VERSIONS {
        let runs = &by_version[version];
        assert_eq!(runs.len(), reference.len(), "{version}: the same runs");
        let (mut agree, mut differ) = (0, 0);
        for (run, (errors, ok)) in runs.iter().zip(&ours) {
            let same = errors.len() == run.errors.len()
                && errors
                    .iter()
                    .zip(&run.errors)
                    .all(|(a, b)| a.0 == b.0 && a.1 == b.1)
                && *ok == run.ok;
            if same {
                agree += 1;
                if version == "4.1.1" {
                    texts.extend(
                        errors
                            .iter()
                            .zip(&run.errors)
                            .filter(|(a, b)| a.2 != b.2)
                            .map(|(a, b)| format!("{}: {} / {}", run.case, a.2, b.2)),
                    );
                }
                continue;
            }
            differ += 1;
            let args = run.args.join(" ");
            match DIFFERENCES.iter().position(|(v, case, word, _)| {
                (*v == version || *v == "*") && *case == run.case && args.contains(word)
            }) {
                Some(index) => used[index] = true,
                None => unexplained.push(format!(
                    "{version}\t{}\t{args}\toracle {}\toxi-ssl {}",
                    run.case,
                    show(&run.errors),
                    show(errors)
                )),
            }
        }
        eprintln!(
            "{version}: {} runs, {agree} agree, {differ} differ",
            agree + differ
        );
    }
    for line in &unexplained {
        eprintln!("unexplained: {line}");
    }
    let stale: Vec<_> = DIFFERENCES
        .iter()
        .zip(&used)
        .filter(|(_, used)| !**used)
        .map(|(entry, _)| entry.1)
        .collect();
    assert_eq!(texts, Vec::<String>::new(), "error texts");
    assert!(unexplained.is_empty(), "{} unexplained", unexplained.len());
    assert!(
        stale.is_empty(),
        "differences that no longer occur: {stale:?}"
    );
}

/// `verify` stops at the first failure, so its error is the first one the
/// report gives under [`Continuation::Stop`] and every continuation.
#[test]
fn verify_is_the_first_reported_failure() {
    for run in runs("4.1.1") {
        let dir = case_dir("4.1.1", &run.case);
        if inputs(&dir, &run.args).is_none() {
            continue;
        }
        let (stop, ok) = oxi(&dir, &run.args, Continuation::Stop);
        let (all, _) = oxi(&dir, &run.args, Continuation::Always);
        assert!(stop.len() <= 1, "{}: {stop:?}", run.case);
        assert_eq!(stop.first(), all.first(), "{}", run.case);
        assert_eq!(ok, stop.is_empty(), "{}", run.case);
    }
}

/// One error `openssl verify` prints, `(code, depth)`, with the errors of
/// the CRL path it follows, printed before it under `[CRL path] `.
type Reported = (Vec<(u32, usize)>, (u32, usize));

/// What `openssl verify` prints for a CRL issuer's own path that fails:
/// each `[CRL path] error N at D` line, in order, before the error 54 it
/// ends in, as live oracle runs print them, against
/// [`VerifyReport::crl_paths`](oxi_ssl::x509::VerifyReport::crl_paths)
/// under [`Continuation::Verify`]: the CRL issuer of
/// `issuer/alternate-key-unvalidated` is self-signed and untrusted (18),
/// and expired too in 2100 (10).
#[test]
fn a_crl_issuer_s_failed_path_reports_its_own_errors() {
    let all = oxi_ssl_conformance::oracles();
    if all.is_empty() {
        eprintln!("SKIP a_crl_issuer_s_failed_path_reports_its_own_errors: no oracle");
        return;
    }
    let case = "revocation/issuer/alternate-key-unvalidated";
    for oracle in &all {
        let version = if oracle.release.0 >= 4 {
            "4.1.1"
        } else {
            "3.5.10"
        };
        let dir = case_dir(version, case);
        for run in runs(version).iter().filter(|run| run.case == case) {
            for time in ["1780272000", "4102444800"] {
                let mut args = run.args.clone();
                if let Some(at) = args.iter().position(|arg| arg == "-attime") {
                    args[at + 1] = time.into();
                }
                let output = oracle
                    .command()
                    .arg("verify")
                    .args(&args)
                    .current_dir(&dir)
                    .env("OPENSSL_CONF", "/dev/null")
                    .stdin(std::process::Stdio::null())
                    .output_in_time()
                    .expect("verify");
                let text =
                    String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned();
                let parse = |line: &str| {
                    let rest = line.strip_prefix("error ")?;
                    let (code, rest) = rest.split_once(" at ")?;
                    let (depth, _) = rest.split_once(" depth lookup")?;
                    Some((code.parse::<u32>().ok()?, depth.parse::<usize>().ok()?))
                };
                let mut theirs: Vec<Reported> = Vec::new();
                let mut pending = Vec::new();
                for line in text.lines() {
                    if let Some(error) = line.strip_prefix("[CRL path] ").and_then(parse) {
                        pending.push(error);
                    } else if let Some(error) = parse(line) {
                        theirs.push((std::mem::take(&mut pending), error));
                    }
                }
                let (targets, intermediates, store, options) =
                    inputs(&dir, &args).expect("the store loads");
                let report = verify_report(
                    &targets[0],
                    &intermediates,
                    &store,
                    &options,
                    Continuation::Verify,
                );
                let mut paths = report.crl_paths().iter().peekable();
                let ours: Vec<Reported> = report
                    .events()
                    .iter()
                    .enumerate()
                    .filter_map(|(index, event)| {
                        let VerifyEvent::Failed(error) = event else {
                            return None;
                        };
                        let nested = paths
                            .next_if(|(before, _)| *before == index)
                            .map(|(_, nested)| {
                                nested
                                    .errors()
                                    .map(|error| (error.code(), error.depth()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        Some((nested, (error.code(), error.depth())))
                    })
                    .collect();
                let label = format!("{} {} {}", oracle.version, run.case, args.join(" "));
                assert_eq!(ours, theirs, "{label}");
                assert!(
                    theirs.iter().any(|(nested, _)| !nested.is_empty()),
                    "{label}: the oracle printed no CRL path"
                );
            }
        }
    }
}

/// RFC 5280 section 6.3.3 (b)(1): a distribution point with a cRLIssuer is
/// served by an indirect CRL from that issuer, and one without by the
/// certificate issuer's own CRLs only. The leaf names two points, A with
/// cRLIssuer X and B with none; X's indirect CRL revokes the leaf. Scoped
/// to A it applies (23); scoped to B, which X does not serve, it is out of
/// scope (44).
#[test]
fn an_indirect_crl_serves_only_the_points_that_name_its_issuer() {
    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::ed25519::SigningKey;
    use oxi_ssl::x509::name::attribute;
    use oxi_ssl::x509::{
        Algorithm, AttributeValue, BasicConstraints, CertificateBuilder, CertificateIssuer,
        CrlBuilder, CrlDistributionPoints, CrlScope, DistributionPoint, DistributionPointName,
        Extension, GeneralName, IssuingDistributionPoint, Name, RevokedCertificate, Validity,
        VerifyErrorKind,
    };
    let name = |text: &str| {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    };
    let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
    let key = |seed: u8| PrivateKey::from(SigningKey::from_seed(&[seed; 32]));
    let (root_key, int_key, x_key, leaf_key) = (key(1), key(2), key(3), key(4));
    let algorithm = Algorithm::for_key(root_key.algorithm(), None).expect("Ed25519");
    let validity = Validity::new(date(2026), date(2036));
    let ca = Extension::from_value(
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    );
    let issue = |serial: u64,
                 issuer: &str,
                 signer: &PrivateKey,
                 subject: &str,
                 key: &PrivateKey,
                 extensions: Vec<Extension>| {
        let mut builder = CertificateBuilder::new(
            serial.into(),
            name(issuer),
            validity,
            name(subject),
            &key.public_key(),
        );
        for extension in extensions {
            builder = builder.extension(extension);
        }
        builder
            .sign_deterministic(signer, algorithm)
            .expect("certificate")
    };
    let root = issue(1, "root", &root_key, "root", &root_key, vec![ca.clone()]);
    let int = issue(2, "root", &root_key, "int", &int_key, vec![ca.clone()]);
    let x = issue(3, "root", &root_key, "X", &x_key, vec![ca]);
    let uri = |text: &str| DistributionPointName::FullName(vec![GeneralName::Uri(text.into())]);
    let points = CrlDistributionPoints(vec![
        DistributionPoint {
            distribution_point: Some(uri("http://crl.example/a")),
            reasons: None,
            crl_issuer: Some(vec![GeneralName::DirectoryName(name("X"))]),
        },
        DistributionPoint {
            distribution_point: Some(uri("http://crl.example/b")),
            reasons: None,
            crl_issuer: None,
        },
    ]);
    let leaf = issue(
        4,
        "int",
        &int_key,
        "leaf",
        &leaf_key,
        vec![Extension::from_value(false, &points)],
    );
    let verdict = |point: &str| {
        let entry = RevokedCertificate::new(4.into(), date(2026))
            .with_extensions(vec![Extension::from_value(
                true,
                &CertificateIssuer(vec![GeneralName::DirectoryName(name("int"))]),
            )])
            .expect("entry");
        let crl = CrlBuilder::new(name("X"), date(2026))
            .next_update(date(2036))
            .revoke(entry)
            .extension(Extension::from_value(
                true,
                &IssuingDistributionPoint {
                    distribution_point: Some(uri(point)),
                    scope: CrlScope::All,
                    only_some_reasons: None,
                    indirect_crl: true,
                },
            ))
            .sign_deterministic(&x_key, algorithm)
            .expect("crl");
        let mut store = TrustStore::new();
        store.add_crl(crl);
        store.add(root.clone());
        let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("date"));
        options.crl_check = CrlCheck::Target;
        options.extended_crl = true;
        verify(&leaf, &[int.clone(), x.clone()], &store, &options)
            .map(|_| ())
            .map_err(|err| (err.kind(), err.depth()))
    };
    assert_eq!(
        verdict("http://crl.example/a"),
        Err((VerifyErrorKind::CertRevoked, 0))
    );
    assert_eq!(
        verdict("http://crl.example/b"),
        Err((VerifyErrorKind::DifferentCrlScope, 0))
    );
}

#[test]
fn a_capath_crl_file_that_does_not_read_is_never_skipped() {
    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::ed25519::SigningKey;
    use oxi_ssl::x509::name::attribute;
    use oxi_ssl::x509::{
        Algorithm, AttributeValue, BasicConstraints, CertificateBuilder, CrlBuilder,
        CrlDistributionPoints, DistributionPoint, DistributionPointName, Extension, GeneralName,
        Name, Validity, VerifyErrorKind, subject_hash,
    };
    let name = |text: &str| {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    };
    let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
    let key = |seed: u8| PrivateKey::from(SigningKey::from_seed(&[seed; 32]));
    let (root_key, int_key, leaf_key) = (key(1), key(2), key(4));
    let algorithm = Algorithm::for_key(root_key.algorithm(), None).expect("Ed25519");
    let validity = Validity::new(date(2026), date(2036));
    let ca = Extension::from_value(
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    );
    let issue = |serial: u64,
                 issuer: &str,
                 signer: &PrivateKey,
                 subject: &str,
                 key: &PrivateKey,
                 extensions: Vec<Extension>| {
        let mut builder = CertificateBuilder::new(
            serial.into(),
            name(issuer),
            validity,
            name(subject),
            &key.public_key(),
        );
        for extension in extensions {
            builder = builder.extension(extension);
        }
        builder
            .sign_deterministic(signer, algorithm)
            .expect("certificate")
    };
    let root = issue(1, "root", &root_key, "root", &root_key, vec![ca.clone()]);
    let int = issue(2, "root", &root_key, "int", &int_key, vec![ca]);
    // The leaf names X as the cRLIssuer of one point; int's own CRL, clean,
    // comes from the store, as a -CAfile's would, or as a -CRLfile would.
    let points = CrlDistributionPoints(vec![DistributionPoint {
        distribution_point: Some(DistributionPointName::FullName(vec![GeneralName::Uri(
            "http://crl.example/a".into(),
        )])),
        reasons: None,
        crl_issuer: Some(vec![GeneralName::DirectoryName(name("X"))]),
    }]);
    let leaf = issue(
        4,
        "int",
        &int_key,
        "leaf",
        &leaf_key,
        vec![Extension::from_value(false, &points)],
    );
    let clean = CrlBuilder::new(name("int"), date(2026))
        .next_update(date(2036))
        .sign_deterministic(&int_key, algorithm)
        .expect("crl");
    let hash = |text: &str| format!("{:08x}", subject_hash(&name(text)));
    let garbage = b"-----BEGIN X509 CRL-----\nMAMCAQU=\n-----END X509 CRL-----\n";
    let mut run = 0;
    let mut verdict = |file: Option<(&str, bool)>, extended: bool, listed: bool| {
        run += 1;
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("capath-unreadable-{run}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        fs::write(dir.join(format!("{}.0", hash("root"))), root.to_pem()).expect("root");
        if let Some((issuer, opens)) = file {
            let path = dir.join(format!("{}.r0", hash(issuer)));
            if opens {
                fs::write(path, garbage).expect("crl");
            } else {
                fs::create_dir(path).expect("a directory, which does not open as a file");
            }
        }
        let mut store = TrustStore::new();
        let loaded = store.add_ca_path(&dir).map_err(|err| err.kind());
        if listed {
            store.add_crl(clean.clone());
        } else {
            store.add_pem(clean.to_pem().as_bytes()).expect("CRL");
        }
        let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("date"));
        options.crl_check = CrlCheck::Target;
        options.extended_crl = extended;
        let verdict = verify(&leaf, std::slice::from_ref(&int), &store, &options)
            .map(|_| ())
            .map_err(|err| (err.kind(), err.depth()));
        fs::remove_dir_all(&dir).expect("clean up");
        (loaded, verdict)
    };
    let unreadable = Err(std::io::ErrorKind::InvalidData);
    let no_crl = Err((VerifyErrorKind::UnableToGetCrl, 0));
    assert_eq!(verdict(None, true, false), (Ok(1), Ok(())));
    // Searching the store opens int's file: both oracles skip it and pass
    // the leaf on the clean CRL; oxi-ssl takes the file for one that
    // might revoke.
    assert_eq!(
        verdict(Some(("int", true)), false, false),
        (unreadable, no_crl)
    );
    assert_eq!(
        verdict(Some(("int", false)), false, false),
        (unreadable, no_crl)
    );
    // A clean CRL given to check against serves the leaf, so the store is
    // not searched and int's file never opened, as in both oracles.
    assert_eq!(
        verdict(Some(("int", true)), false, true),
        (unreadable, Ok(()))
    );
    // Both oracles never open the files of a cRLIssuer's hash, so one
    // that does not read hides nothing, with -extended_crl or without.
    assert_eq!(
        verdict(Some(("X", true)), false, false),
        (unreadable, Ok(()))
    );
    assert_eq!(
        verdict(Some(("X", true)), true, false),
        (unreadable, Ok(()))
    );
}

/// The runs `DIFFERENCES` lists accept any answer, so the stricter one is
/// pinned here: X's newer CRL, whose other entry's certificateIssuer does
/// not decode, ranks where both oracles rank it and fails (36), where both
/// revoke (23); ranked last, X's older clean CRL would pass the leaf.
#[test]
fn an_undecodable_certificate_issuer_never_lets_an_older_crl_stand_in() {
    let case = "revocation/indirect/newer-ci-undecodable";
    let checked: Vec<Run> = runs("4.1.1")
        .into_iter()
        .filter(|run| run.case == case)
        .collect();
    assert_eq!(checked.len(), 2, "-crl_check and -crl_check_all");
    for run in checked {
        let (errors, ok) = oxi(&case_dir("4.1.1", case), &run.args, Continuation::Verify);
        let codes: Vec<(u32, u32)> = errors.iter().map(|error| (error.0, error.1)).collect();
        assert_eq!(codes, [(36, 0)], "{}", run.args.join(" "));
        assert!(!ok);
        let theirs: Vec<(u32, u32)> = run.errors.iter().map(|error| (error.0, error.1)).collect();
        assert_eq!(theirs, [(23, 0)]);
    }
}

/// A CRL found both in a hashed directory's file and given directly, in
/// either order, is used wherever either copy would be: here a revoking CRL
/// of int filed under a hash no lookup opens.
#[test]
fn a_crl_both_filed_and_given_is_used_wherever_either_would_be() {
    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::ed25519::SigningKey;
    use oxi_ssl::x509::name::attribute;
    use oxi_ssl::x509::{
        Algorithm, AttributeValue, BasicConstraints, CertificateBuilder, CrlBuilder, Extension,
        Name, RevokedCertificate, Validity, VerifyErrorKind, subject_hash,
    };
    let name = |text: &str| {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    };
    let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
    let key = |seed: u8| PrivateKey::from(SigningKey::from_seed(&[seed; 32]));
    let (root_key, int_key, leaf_key) = (key(1), key(2), key(4));
    let algorithm = Algorithm::for_key(root_key.algorithm(), None).expect("Ed25519");
    let issue =
        |serial: u64, issuer: &str, signer: &PrivateKey, subject: &str, key: &PrivateKey| {
            let mut builder = CertificateBuilder::new(
                serial.into(),
                name(issuer),
                Validity::new(date(2026), date(2036)),
                name(subject),
                &key.public_key(),
            );
            if subject != "leaf" {
                builder = builder.extension(Extension::from_value(
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: None,
                    },
                ));
            }
            builder
                .sign_deterministic(signer, algorithm)
                .expect("certificate")
        };
    let root = issue(1, "root", &root_key, "root", &root_key);
    let int = issue(2, "root", &root_key, "int", &int_key);
    let leaf = issue(4, "int", &int_key, "leaf", &leaf_key);
    let revoking = CrlBuilder::new(name("int"), date(2026))
        .next_update(date(2036))
        .revoke(RevokedCertificate::new(4u64.into(), date(2026)))
        .sign_deterministic(&int_key, algorithm)
        .expect("crl");
    let root_file = format!("{:08x}.0", subject_hash(&name("root")));
    let (root_pem, crl_pem) = (root.to_pem(), revoking.to_pem());
    let filed = [
        (root_file.as_str(), root_pem.as_bytes()),
        ("deadbeef.r0", crl_pem.as_bytes()),
    ];
    let verdict = |store: &TrustStore| {
        let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("date"));
        options.crl_check = CrlCheck::Target;
        verify(&leaf, std::slice::from_ref(&int), store, &options)
            .map(|_| ())
            .map_err(|err| err.kind())
    };
    let mut store = TrustStore::new();
    assert_eq!(store.add_hashed_files(filed), 1);
    assert_eq!(verdict(&store), Err(VerifyErrorKind::UnableToGetCrl));
    assert!(!store.add_crl(revoking.clone()));
    assert_eq!(verdict(&store), Err(VerifyErrorKind::CertRevoked));
    let mut store = TrustStore::new();
    assert!(store.add_crl(revoking));
    assert_eq!(store.add_hashed_files(filed), 1);
    assert_eq!(verdict(&store), Err(VerifyErrorKind::CertRevoked));
}

#[test]
fn a_revocation_hook_checks_the_certificates_below_the_trust_anchor() {
    use std::cell::RefCell;

    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::ed25519::SigningKey;
    use oxi_ssl::x509::name::attribute;
    use oxi_ssl::x509::{
        Algorithm, AttributeValue, BasicConstraints, CertificateBuilder, Extension, Name,
        Revocation, Validity, VerifyError, verify_with,
    };
    /// Records the depths it is asked to check.
    struct Recorder(RefCell<Vec<usize>>);
    impl Revocation for Recorder {
        fn check(&self, _: &[&Certificate], depth: usize, _: DateTime) -> Result<(), VerifyError> {
            self.0.borrow_mut().push(depth);
            Ok(())
        }
    }
    let name = |text: &str| {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    };
    let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
    let key = |seed: u8| PrivateKey::from(SigningKey::from_seed(&[seed; 32]));
    let (root_key, int_key, leaf_key) = (key(1), key(2), key(4));
    let algorithm = Algorithm::for_key(root_key.algorithm(), None).expect("Ed25519");
    let issue =
        |serial: u64, issuer: &str, signer: &PrivateKey, subject: &str, key: &PrivateKey| {
            let mut builder = CertificateBuilder::new(
                serial.into(),
                name(issuer),
                Validity::new(date(2026), date(2036)),
                name(subject),
                &key.public_key(),
            );
            if subject != "leaf" {
                builder = builder.extension(Extension::from_value(
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: None,
                    },
                ));
            }
            builder
                .sign_deterministic(signer, algorithm)
                .expect("certificate")
        };
    let root = issue(1, "root", &root_key, "root", &root_key);
    let int = issue(2, "root", &root_key, "int", &int_key);
    let leaf = issue(4, "int", &int_key, "leaf", &leaf_key);
    let depths = |stored: &Certificate, partial_chain: bool| {
        let mut store = TrustStore::new();
        store.add(stored.clone());
        let mut options = VerifyOptions::new(DateTime::new(2026, 6, 1, 0, 0, 0).expect("date"));
        options.partial_chain = partial_chain;
        let hook = Recorder(RefCell::new(Vec::new()));
        let path = verify_with(&leaf, std::slice::from_ref(&int), &store, &options, &hook)
            .expect("verifies");
        (path.certificates().len(), hook.0.into_inner())
    };
    assert_eq!(depths(&root, false), (3, vec![0, 1]));
    // The stored leaf anchors the path under -partial_chain; its issuer is
    // built on above it, and nothing is below the anchor.
    assert_eq!(depths(&leaf, true), (2, vec![]));
}

/// What one oracle's `s_client -crl_check -CRL crl.pem` reported against
/// its own `s_server` serving `leaf.pem` from `dir`: each
/// `verify error:num=N` with the depth of the `depth=D` line before it, and
/// the code of `Verify return code`. Every wait has a deadline.
fn s_client_crl_verdicts(
    oracle: &oxi_ssl_conformance::Oracle,
    dir: &Path,
    anchor: &str,
) -> (Vec<(u32, u32)>, Option<u32>) {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::Duration;

    let mut server = oracle
        .command()
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .args(["s_server", "-accept", "127.0.0.1:0", "-naccept", "1"])
        .args(["-cert", "leaf.pem", "-key", "leaf.key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("s_server starts");
    let stdout = server.stdout.take().expect("piped stdout");
    let (lines, ready) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let port = loop {
        match ready.recv_timeout(Duration::from_secs(60)) {
            Ok(line) => {
                if let Some(address) = line.strip_prefix("ACCEPT ") {
                    break address
                        .rsplit(':')
                        .next()
                        .and_then(|port| port.parse::<u16>().ok());
                }
            }
            Err(_) => break None,
        }
    };
    let Some(port) = port else {
        let _ = server.kill();
        let _ = server.wait();
        panic!("{}: s_server printed no ACCEPT within 60 s", oracle.version);
    };
    let output = oracle
        .command()
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
        .args(["-CAfile", anchor, "-crl_check", "-CRL", "crl.pem"])
        .output_within(Duration::from_secs(60))
        .expect("s_client runs");
    let _ = server.kill();
    let _ = server.wait();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut depth = None;
    let mut errors = Vec::new();
    for line in stderr.lines() {
        if let Some(rest) = line.strip_prefix("depth=") {
            depth = rest.split(' ').next().and_then(|d| d.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("verify error:num=") {
            let code = rest.split(':').next().and_then(|c| c.parse::<u32>().ok());
            errors.push((
                code.expect("error number"),
                depth.expect("depth line first"),
            ));
        }
    }
    let code = String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.trim().strip_prefix("Verify return code: "))
        .and_then(|rest| rest.split(' ').next().and_then(|c| c.parse::<u32>().ok()));
    (errors, code)
}

/// RFC 5280 section 6.3.3 (b)(2): a CRL whose issuingDistributionPoint
/// names a point the certificate does not list is of another scope, and
/// gives the certificate no status. Both oracles report that (44), go on
/// through the CRL's other checks, the issuer's keyUsage before it (35)
/// and the validity (12), the signature (8), a critical extension (36) and
/// the entry (23) after it, and end with no CRL to use (3), which
/// `s_client` without `-verify_return_error` prints as its final code,
/// with and without `-crl_download`. oxi-ssl must report the same
/// sequence.
#[test]
fn a_crl_of_another_scope_ends_in_unable_to_get_crl() {
    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::ed25519::SigningKey;
    use oxi_ssl::x509::name::attribute;
    use oxi_ssl::x509::{
        Algorithm, AttributeValue, BasicConstraints, CertificateBuilder, CrlBuilder,
        CrlDistributionPoints, CrlScope, DistributionPoint, DistributionPointName, Extension,
        GeneralName, IssuingDistributionPoint, KeyUsage, Name, RevokedCertificate, Validity,
        date_time_from_unix,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let name = |text: &str| {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    };
    let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
    let key = |seed: u8| PrivateKey::from(SigningKey::from_seed(&[seed; 32]));
    let (root_key, plain_key, leaf_key, stranger_key) = (key(1), key(2), key(3), key(4));
    let algorithm = Algorithm::for_key(root_key.algorithm(), None).expect("Ed25519");
    let root = |subject: &str, signer: &PrivateKey, usage: u16| {
        CertificateBuilder::new(
            1.into(),
            name(subject),
            Validity::new(date(2026), date(2036)),
            name(subject),
            &signer.public_key(),
        )
        .extension(Extension::from_value(
            true,
            &BasicConstraints {
                ca: true,
                path_len_constraint: None,
            },
        ))
        .extension(Extension::from_value(
            true,
            &KeyUsage::new(usage).expect("usage"),
        ))
        .sign_deterministic(signer, algorithm)
        .expect("root")
    };
    let uri = |text: &str| DistributionPointName::FullName(vec![GeneralName::Uri(text.into())]);
    let leaf = |issuer: &str, signer: &PrivateKey| {
        CertificateBuilder::new(
            7.into(),
            name(issuer),
            Validity::new(date(2026), date(2036)),
            name("leaf"),
            &leaf_key.public_key(),
        )
        .extension(Extension::from_value(
            false,
            &CrlDistributionPoints(vec![DistributionPoint {
                distribution_point: Some(uri("http://crl.example/leaf.crl")),
                reasons: None,
                crl_issuer: None,
            }]),
        ))
        .sign_deterministic(signer, algorithm)
        .expect("leaf")
    };
    let other_scope = Extension::from_value(
        true,
        &IssuingDistributionPoint {
            distribution_point: Some(uri("http://elsewhere.example/other.crl")),
            scope: CrlScope::All,
            only_some_reasons: None,
            indirect_crl: false,
        },
    );
    let unknown_critical =
        Extension::new("1.2.3.4".parse().expect("OID"), true, vec![5, 0]).expect("extension");
    // Each case: its name, the issuer's name and key, whether the issuer's
    // keyUsage holds cRLSign, the CRL's signer, its dates, whether it
    // revokes the leaf, and whether it carries an unknown critical
    // extension.
    let cases: [(
        &str,
        &str,
        &PrivateKey,
        bool,
        &PrivateKey,
        (u16, u16),
        bool,
        bool,
    ); 6] = [
        (
            "clean",
            "root",
            &root_key,
            true,
            &root_key,
            (2026, 2036),
            false,
            false,
        ),
        (
            "revoking",
            "root",
            &root_key,
            true,
            &root_key,
            (2026, 2036),
            true,
            false,
        ),
        (
            "expired-revoking",
            "root",
            &root_key,
            true,
            &root_key,
            (2020, 2021),
            true,
            false,
        ),
        (
            "stranger-signed",
            "root",
            &root_key,
            true,
            &stranger_key,
            (2026, 2036),
            false,
            false,
        ),
        (
            "critical-revoking",
            "root",
            &root_key,
            true,
            &root_key,
            (2026, 2036),
            true,
            true,
        ),
        (
            "issuer-without-crl-sign",
            "plain",
            &plain_key,
            false,
            &plain_key,
            (2026, 2036),
            false,
            false,
        ),
    ];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut options =
        VerifyOptions::new(date_time_from_unix(i64::try_from(now).expect("now")).expect("now"));
    options.crl_check = CrlCheck::Target;
    let found = oxi_ssl_conformance::oracles();
    if found.is_empty() {
        eprintln!("SKIP a_crl_of_another_scope_ends_in_unable_to_get_crl: no oracle");
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("crl-of-another-scope");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch folder");
    fs::write(dir.join("leaf.key"), leaf_key.to_pem().as_bytes()).expect("key");
    for (case, issuer, issuer_key, crl_sign, signer, (this, next), revokes, critical) in cases {
        let usage = KeyUsage::KEY_CERT_SIGN | if crl_sign { KeyUsage::CRL_SIGN } else { 0 };
        let anchor = root(issuer, issuer_key, usage);
        let target = leaf(issuer, issuer_key);
        let mut builder = CrlBuilder::new(name(issuer), date(this))
            .next_update(date(next))
            .extension(other_scope.clone());
        if revokes {
            builder = builder.revoke(RevokedCertificate::new(7.into(), date(this)));
        }
        if critical {
            builder = builder.extension(unknown_critical.clone());
        }
        let crl = builder.sign_deterministic(signer, algorithm).expect("crl");
        fs::write(dir.join("anchor.pem"), anchor.to_pem()).expect("anchor");
        fs::write(dir.join("leaf.pem"), target.to_pem()).expect("leaf");
        fs::write(dir.join("crl.pem"), crl.to_pem()).expect("crl");
        let mut store = TrustStore::new();
        store.add_crl(crl);
        store.add(anchor);
        let report = verify_report(&target, &[], &store, &options, Continuation::Always);
        let ours: Vec<(u32, u32)> = report
            .events()
            .iter()
            .filter_map(|event| match event {
                VerifyEvent::Failed(error) => {
                    Some((error.code(), u32::try_from(error.depth()).expect("depth")))
                }
                VerifyEvent::Passed(_) => None,
            })
            .collect();
        for oracle in &found {
            let (theirs, code) = s_client_crl_verdicts(oracle, &dir, "anchor.pem");
            eprintln!("{} {case}: {theirs:?}, final {code:?}", oracle.version);
            assert_eq!(code, Some(3), "{} {case}", oracle.version);
            assert_eq!(ours, theirs, "{} {case}", oracle.version);
        }
        assert_eq!(
            ours.last().map(|&(code, _)| code),
            Some(3),
            "{case}: oxi-ssl's final code, {ours:?}"
        );
    }
}
