//! The path-validation fixtures of `scripts/x509-path-fixtures.sh`: chains
//! each oracle built, and the verdict its `openssl verify` gave, under
//! `vectors/oracle/<version>/x509-path/`.
//!
//! Each line of a version's `verdicts.tsv` is one `openssl verify` run: the
//! case folder, the arguments, and the verdict (`OK`, the first `error N at
//! D depth lookup: TEXT` line, or `FAIL` when verify refused its input).
//! The test turns the arguments into a [`VerifyOptions`], runs oxi-ssl's
//! `verify` on the same files, and compares: `OK` with `OK`, `FAIL` with a
//! refusal, and an error by number and depth, with the text checked against
//! 4.1.1's. Every run where oxi-ssl and an oracle differ must be in
//! [`DIFFERENCES`] with the rule behind oxi-ssl's answer, and every entry
//! there must still differ. Under `--nocapture` it prints every run with
//! the three verdicts. Runs with options oxi-ssl does not take here
//! (`-crl_check` and `-crl_check_all`, which `x509_crl_revocation.rs`
//! runs) are counted and skipped.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::x509::{
    Certificate, Purpose, ReferenceIdentity, TrustStore, VerifyOptions, date_time_from_unix, verify,
};
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// Options oxi-ssl's `verify` does not take.
const UNSUPPORTED: [&str; 2] = ["-crl_check", "-crl_check_all"];

/// Runs where oxi-ssl's verdict differs from an oracle's: the oracle
/// version (`*` for both), the case folder, a word every differing run's arguments
/// contain (empty for all), and the rule behind oxi-ssl's answer.
const DIFFERENCES: &[(&str, &str, &str, &str)] = &[
    (
        "*",
        "pqku/mldsa-encipher",
        "",
        "RFC 9881 section 5, RFC 9909 section 6 and RFC 9935 section 5: an ML-DSA or SLH-DSA key only signs, an ML-KEM key only enciphers keys, so this keyUsage is inconsistent (error 41); both oracles accept it",
    ),
    (
        "*",
        "pqku/mldsa-sign-agree",
        "",
        "RFC 9881 section 5, RFC 9909 section 6 and RFC 9935 section 5: an ML-DSA or SLH-DSA key only signs, an ML-KEM key only enciphers keys, so this keyUsage is inconsistent (error 41); both oracles accept it",
    ),
    (
        "*",
        "pqku/slhdsa-encipher",
        "",
        "RFC 9881 section 5, RFC 9909 section 6 and RFC 9935 section 5: an ML-DSA or SLH-DSA key only signs, an ML-KEM key only enciphers keys, so this keyUsage is inconsistent (error 41); both oracles accept it",
    ),
    (
        "*",
        "pqku/mlkem-sign",
        "",
        "RFC 9881 section 5, RFC 9909 section 6 and RFC 9935 section 5: an ML-DSA or SLH-DSA key only signs, an ML-KEM key only enciphers keys, so this keyUsage is inconsistent (error 41); both oracles accept it",
    ),
    (
        "*",
        "pqku/mlkem-encipher-sign",
        "",
        "RFC 9881 section 5, RFC 9909 section 6 and RFC 9935 section 5: an ML-DSA or SLH-DSA key only signs, an ML-KEM key only enciphers keys, so this keyUsage is inconsistent (error 41); both oracles accept it",
    ),
    (
        "*",
        "pqku/ca-encipher",
        "",
        "RFC 9881 section 5, RFC 9909 section 6 and RFC 9935 section 5: an ML-DSA or SLH-DSA key only signs, an ML-KEM key only enciphers keys, so this keyUsage is inconsistent (error 41); both oracles accept it",
    ),
    (
        "*",
        "level/p224-int",
        "",
        "P-224 and P-192: oxi-ssl-pkey has P-256, P-384 and P-521 only, so a CA key on another curve does not decode (error 6)",
    ),
    (
        "*",
        "level/p224-root",
        "",
        "P-224 and P-192: oxi-ssl-pkey has P-256, P-384 and P-521 only, so a CA key on another curve does not decode (error 6)",
    ),
    (
        "*",
        "level/p192-int",
        "",
        "P-224 and P-192: oxi-ssl-pkey has P-256, P-384 and P-521 only, so a CA key on another curve does not decode (error 6)",
    ),
    (
        "*",
        "policy/all-p1",
        "-explicit_policy",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set",
    ),
    (
        "*",
        "policy/require-explicit",
        "-policy_check",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set",
    ),
    (
        "*",
        "policy/require-explicit",
        "-explicit_policy",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set",
    ),
    (
        "*",
        "policy/require-explicit-leaf-none",
        "",
        "RFC 5280 6.1.4 (i) and 6.1.5 (b): requireExplicitPolicy in a certificate requires a valid policy; oxi-ssl always processes policies, OpenSSL only under a policy option",
    ),
    (
        "*",
        "policy/mapping",
        "-explicit_policy",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set",
    ),
    (
        "*",
        "policy/any-policy-int",
        "-explicit_policy",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set",
    ),
    (
        "*",
        "policy/root-none",
        "-explicit_policy",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set",
    ),
    (
        "*",
        "policy/root-other",
        "-explicit_policy",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set",
    ),
    (
        "*",
        "path/cross-one-expired",
        "",
        "RFC 4158 and RFC 5280 6.1: when the path through the first issuer fails, path building tries the other root; OpenSSL keeps the first issuer it finds",
    ),
    (
        "*",
        "host/exact-match",
        "www.example.com.",
        "a reference name with a final dot is an absolute DNS name; oxi-ssl drops the dot, 4.1.1 refuses the option and 3.5.10 matches nothing",
    ),
    (
        "*",
        "host/cert-trailing-dot",
        "www.example.com.",
        "RFC 5280 4.2.1.6: a dNSName is in preferred name syntax, without a final dot, so a presented name with one matches nothing (as in 4.1.1)",
    ),
    (
        "*",
        "host/wildcard-leftmost",
        "a.example.com.",
        "a reference name with a final dot is an absolute DNS name; oxi-ssl drops the dot, 4.1.1 refuses the option and 3.5.10 matches nothing",
    ),
    (
        "*",
        "host/wildcard-leftmost",
        "-verify_hostname .example.com",
        "RFC 9525 6.1: a reference identifier is a DNS domain name; OpenSSL reads a leading dot as any name below it",
    ),
    (
        "3.5.10",
        "host/wildcard-leftmost",
        "*.example.com",
        "RFC 9525 6.3: wildcards are for presented identifiers only; 4.1.1 refuses this reference too",
    ),
    (
        "*",
        "host/wildcard-partial-prefix",
        "",
        "RFC 9525 6.3: a wildcard is only the whole leftmost label",
    ),
    (
        "*",
        "host/wildcard-partial-suffix",
        "",
        "RFC 9525 6.3: a wildcard is only the whole leftmost label",
    ),
    (
        "*",
        "host/wildcard-over-a-label",
        "bücher",
        "RFC 9525 6.3: U-labels in a reference name are converted to A-labels",
    ),
    (
        "*",
        "host/a-label",
        "bücher",
        "RFC 9525 6.3: U-labels in a reference name are converted to A-labels",
    ),
    (
        "3.5.10",
        "host/ipv6",
        "::1",
        "RFC 9525 6.1: an IP address is an IP-ID, not a DNS-ID; 4.1.1 refuses it as a host name too",
    ),
    (
        "3.5.10",
        "host/cn-fallback",
        "",
        "RFC 9525 removed the CN-ID: only subjectAltName names the service, as in 4.1.1",
    ),
    (
        "3.5.10",
        "host/cn-fallback-wildcard",
        "",
        "RFC 9525 removed the CN-ID: only subjectAltName names the service, as in 4.1.1",
    ),
    (
        "3.5.10",
        "host/cn-with-ip-san-only",
        "",
        "RFC 9525 removed the CN-ID: only subjectAltName names the service, as in 4.1.1",
    ),
    (
        "3.5.10",
        "host/cn-ip",
        "",
        "RFC 9525 removed the CN-ID: only subjectAltName names the service, as in 4.1.1",
    ),
    (
        "3.5.10",
        "host/email-san",
        "example.com",
        "an email reference needs a local part; 4.1.1 refuses this one too",
    ),
    (
        "3.5.10",
        "host/email-subject-only",
        "",
        "RFC 5280 4.2.1.6: email addresses belong in subjectAltName; 4.1.1 also stopped reading the subject's emailAddress",
    ),
    (
        "3.5.10",
        "nc/dns-domain-permitted-int-cn-out",
        "",
        "RFC 5280 4.2.1.10: dNSName constraints apply to dNSName names, which the CN is not, as in 4.1.1",
    ),
    (
        "3.5.10",
        "nc/dns-domain-permitted-root-cn-out",
        "",
        "RFC 5280 4.2.1.10: dNSName constraints apply to dNSName names, which the CN is not, as in 4.1.1",
    ),
    (
        "3.5.10",
        "nc/dns-domain-excluded-int-cn-in",
        "",
        "RFC 5280 4.2.1.10: dNSName constraints apply to dNSName names, which the CN is not, as in 4.1.1",
    ),
    (
        "3.5.10",
        "nc/dns-domain-excluded-root-cn-in",
        "",
        "RFC 5280 4.2.1.10: dNSName constraints apply to dNSName names, which the CN is not, as in 4.1.1",
    ),
    (
        "3.5.10",
        "time/boundaries",
        "1788220800",
        "RFC 5280 4.1.2.5: the validity period includes notAfter, as in 4.1.1",
    ),
    (
        "*",
        "errors/duplicate-subject-alt-name",
        "",
        "RFC 5280 4.2: a certificate MUST NOT include an extension twice; oxi-ssl refuses to read it",
    ),
    (
        "*",
        "errors/duplicate-unknown-extension",
        "",
        "RFC 5280 4.2: a certificate MUST NOT include an extension twice; oxi-ssl refuses to read it",
    ),
    (
        "*",
        "nc/ipv4-excluded-int-v4-mapped",
        "",
        "RFC 5280 4.2.1.10 and RFC 4291 2.5.5.2: an IPv4-mapped IPv6 address names the IPv4 host, so an excluded IPv4 subtree that holds it excludes it; both oracles compare it as IPv6 only",
    ),
    (
        "*",
        "nc/ipv4-excluded-root-v4-mapped",
        "",
        "RFC 5280 4.2.1.10 and RFC 4291 2.5.5.2: an IPv4-mapped IPv6 address names the IPv4 host, so an excluded IPv4 subtree that holds it excludes it; both oracles compare it as IPv6 only",
    ),
    (
        "*",
        "review/v4mapped-excluded",
        "",
        "RFC 5280 4.2.1.10 and RFC 4291 2.5.5.2: an IPv4-mapped IPv6 address names the IPv4 host, so an excluded IPv4 subtree that holds it excludes it; both oracles compare it as IPv6 only",
    ),
    (
        "*",
        "review/uri-trailing-dot",
        "",
        "RFC 5280 4.2.1.10: a URI constraint applies to the host as a domain name, and a final dot names the same host (RFC 1034 3.1), so evil.example.com. is inside an excluded evil.example.com; both oracles compare the text",
    ),
    (
        "*",
        "review/uri-ip-literal",
        "",
        "RFC 5280 4.2.1.10: a URI constraint applies to a host given as a domain name, so a URI whose host is an IP literal cannot be checked against it (error 53); both oracles report it outside the subtree (47)",
    ),
    (
        "*",
        "review/pol-anymap",
        "-attime 1780272000 leaf.pem",
        "RFC 5280 6.1.1 (c) and 6.1.4: oxi-ssl always processes policies from anyPolicy, so a mapping to anyPolicy (6.1.4 (a)) or a requireExplicitPolicy fails without a policy option; OpenSSL processes policies only under one",
    ),
    (
        "*",
        "review/explicit-decrement",
        "-attime 1780272000 leaf.pem",
        "RFC 5280 6.1.1 (c) and 6.1.4: oxi-ssl always processes policies from anyPolicy, so a mapping to anyPolicy (6.1.4 (a)) or a requireExplicitPolicy fails without a policy option; OpenSSL processes policies only under one",
    ),
    (
        "*",
        "review/int-eku-any",
        "",
        "RFC 5280 4.2.1.12: anyExtendedKeyUsage in a CA's extendedKeyUsage allows every purpose; both oracles refuse a CA whose usages are anyExtendedKeyUsage and others than the purpose's",
    ),
    (
        "*",
        "review/int-eku-any-codesign",
        "",
        "RFC 5280 4.2.1.12: anyExtendedKeyUsage in a CA's extendedKeyUsage allows every purpose; both oracles refuse a CA whose usages are anyExtendedKeyUsage and others than the purpose's",
    ),
    (
        "*",
        "review/ns-trailing",
        "",
        "RFC 5280 4.2 and X.690 10: an extension value is one DER value, so a Netscape certificate type with an octet after its BIT STRING is malformed and the certificate does not chain (error 20, as for any malformed extension in both oracles); both oracles read the BIT STRING and ignore the octet",
    ),
    (
        "*",
        "hostile/tangle-6",
        "",
        "RFC 4158 and RFC 5280 6.1: when the path through one issuer fails, path building tries the others, and a path never repeats a subject and key; OpenSSL keeps the first issuer it finds",
    ),
    (
        "*",
        "review/email-trailing-dot",
        "",
        "RFC 5280 4.2.1.10: an email constraint compares the domain as a host name, and a final dot names the same host (RFC 1034 3.1), so x@evil.example.com. is inside an excluded evil.example.com; both oracles compare the text",
    ),
    (
        "*",
        "hostile/loop-ab",
        "",
        "RFC 4158 loop detection: a path never repeats a subject and key, so the A and B loop ends at the first certificate that would repeat the leaf's; OpenSSL follows distinct certificates of the loop until they or the depth run out",
    ),
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Verdict {
    Ok,
    Error { code: u32, depth: u32, text: String },
    Fail,
}

impl Verdict {
    fn parse(text: &str) -> Self {
        if text == "OK" {
            return Self::Ok;
        }
        if text.starts_with("FAIL") {
            return Self::Fail;
        }
        let rest = text
            .strip_prefix("error ")
            .unwrap_or_else(|| panic!("verdict {text}"));
        let (code, rest) = rest
            .split_once(" at ")
            .unwrap_or_else(|| panic!("verdict {text}"));
        let (depth, text) = rest
            .split_once(" depth lookup: ")
            .unwrap_or_else(|| panic!("verdict {text}"));
        Self::Error {
            code: code.parse().unwrap_or_else(|_| panic!("code {code}")),
            depth: depth.parse().unwrap_or_else(|_| panic!("depth {depth}")),
            text: text.to_string(),
        }
    }

    /// The same outcome: both accept, both refuse the input, or the same
    /// error number at the same depth.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Error { code, depth, .. },
                Self::Error {
                    code: c, depth: d, ..
                },
            ) => code == c && depth == d,
            _ => self == other,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("OK"),
            Self::Error { code, depth, text } => {
                write!(f, "error {code} at {depth} depth lookup: {text}")
            }
            Self::Fail => f.write_str("FAIL"),
        }
    }
}

struct Run {
    case: String,
    args: Vec<String>,
    verdict: Verdict,
}

fn root(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("x509-path")
}

fn load(version: &str) -> Vec<Run> {
    let path = root(version).join("verdicts.tsv");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    text.lines()
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert!(fields.len() >= 3, "{line}");
            Run {
                case: fields[0].to_string(),
                args: fields[1].split(' ').map(str::to_string).collect(),
                verdict: Verdict::parse(fields[2]),
            }
        })
        .collect()
}

/// Why oxi-ssl does not run a line.
#[derive(Debug)]
struct Unsupported(String);

fn read_certificates(path: &Path) -> Result<Vec<Certificate>, Verdict> {
    let bytes = fs::read(path).map_err(|_| Verdict::Fail)?;
    Certificate::from_pem_all(&bytes).map_err(|_| Verdict::Fail)
}

/// oxi-ssl's verdict on one line, run in the case folder `dir`.
fn oxi_verdict(dir: &Path, args: &[String]) -> Result<Verdict, Unsupported> {
    if let Some(option) = args.iter().find(|arg| UNSUPPORTED.contains(&arg.as_str())) {
        return Err(Unsupported(option.clone()));
    }
    let mut store = TrustStore::new();
    let mut intermediates = Vec::new();
    let mut options = VerifyOptions::new(date_time_from_unix(0).expect("epoch"));
    let mut hostname = None;
    let mut ip = None;
    let mut email = None;
    let mut target = None;
    let mut iter = args.iter();
    let run = (|| -> Result<Verdict, Verdict> {
        while let Some(arg) = iter.next() {
            let mut value = || iter.next().cloned().unwrap_or_default();
            match arg.as_str() {
                "-CAfile" | "-trusted" => {
                    store
                        .add_ca_file(dir.join(value()))
                        .map_err(|_| Verdict::Fail)?;
                }
                "-CApath" => {
                    store
                        .add_ca_path(dir.join(value()))
                        .map_err(|_| Verdict::Fail)?;
                }
                "-untrusted" => intermediates.extend(read_certificates(&dir.join(value()))?),
                "-attime" => {
                    let seconds: i64 = value().parse().map_err(|_| Verdict::Fail)?;
                    options.time = date_time_from_unix(seconds).map_err(|_| Verdict::Fail)?;
                }
                "-purpose" => {
                    options.purpose = Some(Purpose::from_name(&value()).ok_or(Verdict::Fail)?);
                }
                "-partial_chain" => options.partial_chain = true,
                "-verify_depth" => {
                    options.max_depth = value().parse().map_err(|_| Verdict::Fail)?;
                }
                "-policy" => {
                    let oid: ObjectIdentifier = value().parse().map_err(|_| Verdict::Fail)?;
                    options.initial_policies.push(oid);
                }
                "-explicit_policy" => options.explicit_policy = true,
                "-inhibit_map" => options.inhibit_policy_mapping = true,
                "-inhibit_any" => options.inhibit_any_policy = true,
                "-verify_hostname" => {
                    hostname = Some(ReferenceIdentity::dns(&value()).map_err(|_| Verdict::Fail)?);
                }
                "-verify_ip" => {
                    ip = Some(ReferenceIdentity::ip(&value()).map_err(|_| Verdict::Fail)?)
                }
                "-verify_email" => {
                    email = Some(ReferenceIdentity::email(&value()).map_err(|_| Verdict::Fail)?);
                }
                "-auth_level" => {
                    options.security_level = Some(value().parse().map_err(|_| Verdict::Fail)?);
                }
                "-check_ss_sig" => options.check_self_signature = true,
                "-ignore_critical" => options.ignore_critical = true,
                "-x509_strict" => options.x509_strict = true,
                "-policy_check" | "-no-CApath" | "-no-CAstore" | "-no-CAfile" => {}
                file if !file.starts_with('-') => target = Some(dir.join(file)),
                other => panic!("option {other} has no mapping"),
            }
        }
        options.identities.extend(hostname.take());
        options.identities.extend(ip.take());
        options.identities.extend(email.take());
        let target = read_certificates(&target.take().ok_or(Verdict::Fail)?)?
            .into_iter()
            .next()
            .ok_or(Verdict::Fail)?;
        Ok(match verify(&target, &intermediates, &store, &options) {
            Ok(_) => Verdict::Ok,
            Err(err) => Verdict::Error {
                code: err.code(),
                depth: u32::try_from(err.depth()).expect("depth"),
                text: err.text().to_string(),
            },
        })
    })();
    Ok(run.unwrap_or_else(|verdict| verdict))
}

#[test]
fn fixtures_against_both_oracles() {
    let mut runs_by_version = BTreeMap::new();
    for version in VERSIONS {
        runs_by_version.insert(version, load(version));
    }
    let reference = &runs_by_version["4.1.1"];
    let mut ours = Vec::new();
    let mut skipped = BTreeMap::<String, usize>::new();
    for run in reference {
        let dir = root("4.1.1").join(&run.case);
        match oxi_verdict(&dir, &run.args) {
            Ok(verdict) => ours.push(Some(verdict)),
            Err(Unsupported(option)) => {
                *skipped.entry(option).or_default() += 1;
                ours.push(None);
            }
        }
    }
    println!("case\targuments\t4.1.1\t3.5.10\toxi-ssl");
    let older = &runs_by_version["3.5.10"];
    for ((run, old), ours) in reference.iter().zip(older).zip(&ours) {
        let ours = ours
            .as_ref()
            .map_or_else(|| "not run".to_string(), ToString::to_string);
        println!(
            "{}\t{}\t{}\t{}\t{ours}",
            run.case,
            run.args.join(" "),
            run.verdict,
            old.verdict
        );
    }
    let mut unexplained = Vec::new();
    let mut used = vec![false; DIFFERENCES.len()];
    let mut text_mismatches = Vec::new();
    for version in VERSIONS {
        let runs = &runs_by_version[version];
        assert_eq!(runs.len(), reference.len(), "{version}: same runs as 4.1.1");
        let mut agree = 0;
        let mut differ = 0;
        for (run, ours) in runs.iter().zip(&ours) {
            let Some(ours) = ours else {
                continue;
            };
            if ours.same(&run.verdict) {
                agree += 1;
                if version == "4.1.1"
                    && let (Verdict::Error { text: mine, .. }, Verdict::Error { text: theirs, .. }) =
                        (ours, &run.verdict)
                    && mine.trim_end() != theirs.trim_end()
                {
                    text_mismatches.push(format!("{}: {mine} / {theirs}", run.case));
                }
                continue;
            }
            differ += 1;
            let args = run.args.join(" ");
            let explained = DIFFERENCES.iter().position(|(v, case, word, _)| {
                (*v == version || *v == "*") && *case == run.case && args.contains(word)
            });
            match explained {
                Some(index) => used[index] = true,
                None => unexplained.push(format!(
                    "{version}\t{}\t{args}\toracle {}\toxi-ssl {ours}",
                    run.case, run.verdict
                )),
            }
        }
        eprintln!(
            "{version}: {} runs, {agree} agree, {differ} differ",
            agree + differ
        );
    }
    let total_skipped: usize = skipped.values().sum();
    eprintln!("skipped {total_skipped} runs for options oxi-ssl does not take: {skipped:?}");
    for line in &unexplained {
        println!("unexplained: {line}");
    }
    let stale: Vec<_> = DIFFERENCES
        .iter()
        .zip(&used)
        .filter(|(_, used)| !**used)
        .map(|(entry, _)| entry)
        .collect();
    assert_eq!(text_mismatches, Vec::<String>::new(), "error texts");
    assert!(
        unexplained.is_empty(),
        "{} unexplained differences",
        unexplained.len()
    );
    assert!(
        stale.is_empty(),
        "differences that no longer occur: {stale:?}"
    );
    assert_eq!(reference.len(), 1111);
}

/// The RSA chains verify: PKCS#1 v1.5, RSASSA-PSS signed by rsaEncryption
/// keys, and RSASSA-PSS keys whose parameters bind the signatures.
#[test]
fn rsa_chains_verify() {
    for case in ["chain/rsa", "chain/rsa-pss-padding", "chain/rsa-pss-key"] {
        let dir = root("4.1.1").join(case);
        let read = |file: &str| {
            read_certificates(&dir.join(file)).unwrap_or_else(|_| panic!("{case}: {file}"))
        };
        let mut store = TrustStore::new();
        for certificate in read("trusted.pem") {
            store.add(certificate);
        }
        let leaf = read("leaf.pem").into_iter().next().expect("leaf");
        let options = VerifyOptions::new(date_time_from_unix(1_780_272_000).expect("time"));
        assert!(
            verify(&leaf, &read("untrusted.pem"), &store, &options).is_ok(),
            "{case}"
        );
    }
}
