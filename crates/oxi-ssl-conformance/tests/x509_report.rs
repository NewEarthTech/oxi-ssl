//! `verify_report` against each `openssl` oracle from `oracles()`: every
//! error `openssl verify` prints, and every callback `s_client -verify`
//! prints, in order.
//!
//! - `notes_chains_report_like_verify`: the chains of the study of
//!   `openssl verify` that defined the continue-or-stop rules (`pki.sh`),
//!   built here with fixed Ed25519 keys, and each of its runs, through
//!   `verify` on each oracle and [`verify_report`] under
//!   [`Continuation::Verify`]: the `(error, depth)` sequences must match.
//! - `fixtures_report_like_verify`: the same for every run of the
//!   path-validation fixtures (`vectors/oracle/<version>/x509-path/`). A
//!   run whose first error already differs is `x509_path_fixtures.rs`'s
//!   business and is counted apart; every other difference must be in
//!   [`DIFFERENCES`] with its rule.
//! - `s_client_callbacks_match`: `s_server` serving good, expired,
//!   untrusted, self-signed, wrong-host and other chains to `s_client
//!   -verify`, whose `depth=`, `verify error:num=` and `verify return:`
//!   lines must match [`verify_report`] under [`Continuation::Always`],
//!   event for event.
//! - `verify_is_the_first_event`: over every fixture run and every
//!   x509-limbo case, under each [`Continuation`], the report's result is
//!   `verify`'s and its first failure is `verify`'s error.
//! - `hostile_chains_stay_in_budget` (ignored, a timing): the `hostile/`
//!   fixtures through the report under each continuation.
//!
//! Under `--nocapture` each test prints every run with the sequences.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl::asn1::{DateTime, ObjectIdentifier, Tag};
use oxi_ssl::pkcs::{PrivateKey, PublicKey};
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::{NameContext, NameFlags, attribute, object_name};
use oxi_ssl::x509::{
    Algorithm, Any, AttributeValue, AuthorityKeyIdentifier, BasicConstraints, Certificate,
    CertificateBuilder, CertificatePolicies, Continuation, ExtendedKeyUsage, Extension,
    GeneralName, GeneralSubtree, KeyUsage, Name, NameConstraints, PolicyInformation,
    PolicyQualifier, Purpose, ReferenceIdentity, SubjectAltName, SubjectKeyIdentifier, TrustStore,
    ValidPolicy, Validity, VerifyEvent, VerifyOptions, VerifyReport, date_time_from_unix, verify,
    verify_report,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::{self, vectors_dir};
use oxi_ssl_conformance::{Oracle, oracles};

const THREADS: usize = 4;

/// Options oxi-ssl does not take.
const UNSUPPORTED: [&str; 3] = ["-crl_check", "-crl_check_all", "-no_check_time"];

/// Fixture runs whose error sequence differs from an oracle's after an
/// agreeing first error: the oracle version (`*` for both), the case
/// folder (its variants included), a word the run's arguments hold (empty
/// for all), and the rule. Each is a verdict `x509_path_fixtures.rs`
/// records, showing after the dates of the `expired` variant.
const DIFFERENCES: &[(&str, &str, &str, &str)] = &[
    ("*", "nc/ipv4-excluded-int-v4-mapped", "", V4_MAPPED),
    ("*", "nc/ipv4-excluded-root-v4-mapped", "", V4_MAPPED),
    ("*", "review/v4mapped-excluded", "", V4_MAPPED),
    (
        "*",
        "review/uri-trailing-dot",
        "",
        "RFC 5280 4.2.1.10: a URI constraint applies to the host as a domain name, and a final dot names the same host (RFC 1034 3.1); both oracles compare the text",
    ),
    (
        "*",
        "review/email-trailing-dot",
        "",
        "RFC 5280 4.2.1.10: an email constraint compares the domain as a host name, and a final dot names the same host (RFC 1034 3.1); both oracles compare the text",
    ),
    (
        "*",
        "review/uri-ip-literal",
        "",
        "RFC 5280 4.2.1.10: a URI whose host is an IP literal cannot be checked against a URI constraint (53); both oracles report it outside the subtree (47)",
    ),
    ("*", "policy/all-p1", "-explicit_policy", POLICY_START),
    ("*", "policy/require-explicit", "", POLICY_START),
    ("*", "policy/mapping", "-explicit_policy", POLICY_START),
    (
        "*",
        "policy/any-policy-int",
        "-explicit_policy",
        POLICY_START,
    ),
    ("*", "policy/root-none", "-explicit_policy", POLICY_START),
    ("*", "policy/root-other", "-explicit_policy", POLICY_START),
    ("*", "policy/require-explicit-leaf-none", "", POLICY_ALWAYS),
    ("*", "review/pol-anymap", "", POLICY_ALWAYS),
    ("*", "review/explicit-decrement", "", POLICY_ALWAYS),
    (
        "3.5.10",
        "nc/dns-domain-permitted-int-cn-out",
        "",
        CN_NOT_DNS,
    ),
    (
        "3.5.10",
        "nc/dns-domain-permitted-root-cn-out",
        "",
        CN_NOT_DNS,
    ),
    ("3.5.10", "nc/dns-domain-excluded-int-cn-in", "", CN_NOT_DNS),
    (
        "3.5.10",
        "nc/dns-domain-excluded-root-cn-in",
        "",
        CN_NOT_DNS,
    ),
    ("*", "level/p224-int", "", P224),
    ("*", "level/p224-root", "", P224),
    ("*", "level/p192-int", "", P224),
];

const V4_MAPPED: &str = "RFC 5280 4.2.1.10 and RFC 4291 2.5.5.2: an IPv4-mapped IPv6 address names the IPv4 host, so an excluded IPv4 subtree that holds it excludes it (48); both oracles compare it as IPv6 only";
const POLICY_START: &str = "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set";
const POLICY_ALWAYS: &str = "RFC 5280 6.1.1 (c) and 6.1.4: oxi-ssl always processes policies from anyPolicy, so a mapping to anyPolicy (42) or a requireExplicitPolicy (43) fails without a policy option; OpenSSL processes policies only under one";
const CN_NOT_DNS: &str = "RFC 5280 4.2.1.10: dNSName constraints apply to dNSName names, which the CN is not, as in 4.1.1";
const P224: &str = "P-224 and P-192: oxi-ssl-pkey has P-256, P-384 and P-521 only, so a CA key on another curve does not decode (6), which ends the signature stage";

/// One run's errors, `(code, depth)` in order, or `None` when the command
/// refused its input.
type Errors = Option<Vec<(u32, usize)>>;

/// What one run verifies: the target, the intermediates, the store and the
/// options, from `openssl verify` arguments run in a folder.
struct Inputs {
    target: Certificate,
    intermediates: Vec<Certificate>,
    store: TrustStore,
    options: VerifyOptions,
}

/// Why a run is not compared.
#[derive(Debug)]
enum Skip {
    /// An option oxi-ssl does not take.
    Unsupported(&'static str),
    /// Input oxi-ssl refuses to read.
    Refused,
}

fn read_certificates(path: &Path) -> Result<Vec<Certificate>, Skip> {
    let bytes = fs::read(path).map_err(|_| Skip::Refused)?;
    Certificate::from_pem_all(&bytes).map_err(|_| Skip::Refused)
}

/// The inputs of `openssl verify ARGS` with the one target `target`, run
/// in `dir`. Identities are given in the order the oracles check them:
/// host names, then email addresses, then IP addresses.
fn inputs(dir: &Path, args: &[&str], target: &str) -> Result<Inputs, Skip> {
    if let Some(option) = UNSUPPORTED.iter().find(|option| args.contains(option)) {
        return Err(Skip::Unsupported(option));
    }
    let mut store = TrustStore::new();
    let mut intermediates = Vec::new();
    let mut options = VerifyOptions::new(date_time_from_unix(0).expect("epoch"));
    let (mut hosts, mut emails, mut ips) = (Vec::new(), Vec::new(), Vec::new());
    let mut iter = args.iter();
    while let Some(&arg) = iter.next() {
        let mut value = || iter.next().copied().unwrap_or_default();
        match arg {
            "-CAfile" | "-trusted" => {
                store
                    .add_ca_file(dir.join(value()))
                    .map_err(|_| Skip::Refused)?;
            }
            "-CApath" => {
                store
                    .add_ca_path(dir.join(value()))
                    .map_err(|_| Skip::Refused)?;
            }
            "-untrusted" => intermediates.extend(read_certificates(&dir.join(value()))?),
            "-attime" => {
                let seconds: i64 = value().parse().map_err(|_| Skip::Refused)?;
                options.time = date_time_from_unix(seconds).map_err(|_| Skip::Refused)?;
            }
            "-purpose" => {
                options.purpose = Some(Purpose::from_name(value()).ok_or(Skip::Refused)?);
            }
            "-partial_chain" => options.partial_chain = true,
            "-verify_depth" => options.max_depth = value().parse().map_err(|_| Skip::Refused)?,
            "-policy" => {
                let oid: ObjectIdentifier = value().parse().map_err(|_| Skip::Refused)?;
                options.initial_policies.push(oid);
            }
            "-explicit_policy" => options.explicit_policy = true,
            "-inhibit_map" => options.inhibit_policy_mapping = true,
            "-inhibit_any" => options.inhibit_any_policy = true,
            "-verify_hostname" => {
                hosts.push(ReferenceIdentity::dns(value()).map_err(|_| Skip::Refused)?);
            }
            "-verify_ip" => ips.push(ReferenceIdentity::ip(value()).map_err(|_| Skip::Refused)?),
            "-verify_email" => {
                emails.push(ReferenceIdentity::email(value()).map_err(|_| Skip::Refused)?);
            }
            "-auth_level" => {
                options.security_level = Some(value().parse().map_err(|_| Skip::Refused)?);
            }
            "-check_ss_sig" => options.check_self_signature = true,
            "-ignore_critical" => options.ignore_critical = true,
            "-x509_strict" => options.x509_strict = true,
            "-policy_check" | "-no-CApath" | "-no-CAstore" | "-no-CAfile" | "-verbose"
            | "-show_chain" | "-policy_print" | "--" => {}
            file if !file.starts_with('-') => {}
            other => panic!("option {other} has no mapping"),
        }
    }
    options.identities.extend(hosts);
    options.identities.extend(emails);
    options.identities.extend(ips);
    let target = read_certificates(&dir.join(target))?
        .into_iter()
        .next()
        .ok_or(Skip::Refused)?;
    Ok(Inputs {
        target,
        intermediates,
        store,
        options,
    })
}

/// The target files of `openssl verify ARGS`: every argument that is not
/// an option or an option's value.
fn targets<'a>(args: &[&'a str]) -> Vec<&'a str> {
    target_positions(args)
        .into_iter()
        .map(|index| args[index])
        .collect()
}

fn target_positions(args: &[&str]) -> Vec<usize> {
    const VALUED: [&str; 13] = [
        "-CAfile",
        "-trusted",
        "-CApath",
        "-untrusted",
        "-attime",
        "-purpose",
        "-verify_depth",
        "-policy",
        "-verify_hostname",
        "-verify_ip",
        "-verify_email",
        "-auth_level",
        "-nameopt",
    ];
    let mut found = Vec::new();
    let mut iter = args.iter().enumerate();
    while let Some((index, &arg)) = iter.next() {
        if VALUED.contains(&arg) {
            iter.next();
        } else if !arg.starts_with('-') {
            found.push(index);
        }
    }
    found
}

/// The errors `openssl verify` prints for `target` alone.
fn oracle_errors(oracle: &Oracle, dir: &Path, args: &[&str], target: &str) -> Errors {
    let positions = target_positions(args);
    let options: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|(index, _)| !positions.contains(index))
        .map(|(_, arg)| *arg)
        .collect();
    let output = oracle
        .command()
        .arg("verify")
        .args(&options)
        .arg(target)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::null())
        .output_in_time()
        .expect("verify");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let errors: Vec<(u32, usize)> = stderr
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("error ")?;
            let (code, rest) = rest.split_once(" at ")?;
            let (depth, _) = rest.split_once(" depth lookup")?;
            Some((code.parse().ok()?, depth.parse().ok()?))
        })
        .collect();
    if stdout.contains(": OK") || !errors.is_empty() {
        Some(errors)
    } else {
        None
    }
}

fn report_errors(report: &VerifyReport) -> Vec<(u32, usize)> {
    report
        .errors()
        .map(|error| (error.code(), error.depth()))
        .collect()
}

fn show(errors: &Errors) -> String {
    match errors {
        None => "refused".into(),
        Some(errors) if errors.is_empty() => "OK".into(),
        Some(errors) => errors
            .iter()
            .map(|(code, depth)| format!("{code}@{depth}"))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// Runs `jobs` on [`THREADS`] threads and gives their results in order.
fn parallel<T: Send>(jobs: usize, run: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(jobs));
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                loop {
                    let job = next.fetch_add(1, Ordering::Relaxed);
                    if job >= jobs {
                        break;
                    }
                    let result = run(job);
                    results.lock().expect("lock").push((job, result));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("lock");
    results.sort_by_key(|(job, _)| *job);
    results.into_iter().map(|(_, result)| result).collect()
}

// ---------------------------------------------------------------------
// The chains of the `openssl verify` study (pki.sh), built here.

/// `NOT_BEFORE` to `NOT_AFTER` of the ordinary certificates, and the old
/// and new periods of the variants.
const PERIODS: [(u16, u16); 3] = [(2026, 2036), (2020, 2021), (2030, 2036)];
const NOW: &str = "1780272000";

fn name(common_name: &str) -> Name {
    Name::from_attributes([
        (attribute::COUNTRY, AttributeValue::Printable("US".into())),
        (
            attribute::ORGANIZATION,
            AttributeValue::Utf8("oxi-ssl".into()),
        ),
        (
            attribute::COMMON_NAME,
            AttributeValue::Utf8(common_name.into()),
        ),
    ])
}

fn ed25519(seed: u8) -> PrivateKey {
    PrivateKey::from(SigningKey::from_seed(&[seed; 32]))
}

/// A key identifier for the key of seed `seed`.
fn key_id(seed: u8) -> Vec<u8> {
    vec![seed; 20]
}

/// The extensions of one certificate, as pki.sh's configuration lines.
#[derive(Clone, Copy, PartialEq)]
enum Profile {
    /// `CA`: critical CA:TRUE, critical keyCertSign and cRLSign, SKI.
    Root,
    /// `CAI`: `CA` and an AKI.
    Ca,
    /// `EE`: critical CA:FALSE, critical digitalSignature, SKI, AKI, SAN
    /// DNS:leaf.example.
    Leaf,
    /// `EEN`: `EE` without the key identifiers.
    LeafNoIds,
}

struct Spec {
    file: &'static str,
    subject: &'static str,
    issuer: &'static str,
    /// Seeds of the subject's and the signer's keys.
    key: u8,
    signer: u8,
    profile: Profile,
    period: usize,
    extra: Vec<Extension>,
    /// Replaces the profile's basicConstraints or keyUsage.
    basic: Option<BasicConstraints>,
    usage: Option<u16>,
    public_key: Option<PublicKey>,
}

fn spec(
    file: &'static str,
    subject: &'static str,
    issuer: &'static str,
    key: u8,
    signer: u8,
) -> Spec {
    Spec {
        file,
        subject,
        issuer,
        key,
        signer,
        profile: if key == signer {
            Profile::Root
        } else {
            Profile::Ca
        },
        period: 0,
        extra: Vec::new(),
        basic: None,
        usage: None,
        public_key: None,
    }
}

fn build(spec: Spec) -> Certificate {
    let (from, to) = PERIODS[spec.period];
    let validity = Validity::new(
        DateTime::new(from, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(to, 1, 1, 0, 0, 0).expect("date"),
    );
    let key = ed25519(spec.key);
    let public_key = spec.public_key.unwrap_or_else(|| key.public_key());
    let ca = matches!(spec.profile, Profile::Root | Profile::Ca);
    let basic = spec.basic.unwrap_or(BasicConstraints {
        ca,
        path_len_constraint: None,
    });
    let usage = spec.usage.unwrap_or(if ca {
        KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN
    } else {
        KeyUsage::DIGITAL_SIGNATURE
    });
    let mut builder = CertificateBuilder::new(
        if ca { 1.into() } else { 2.into() },
        name(spec.issuer),
        validity,
        name(spec.subject),
        &public_key,
    )
    .extension(Extension::from_value(true, &basic))
    .extension(Extension::from_value(
        true,
        &KeyUsage::new(usage).expect("usage"),
    ));
    if spec.profile != Profile::LeafNoIds {
        builder = builder.extension(Extension::from_value(
            false,
            &SubjectKeyIdentifier(key_id(spec.key)),
        ));
        if matches!(spec.profile, Profile::Ca | Profile::Leaf) {
            builder = builder.extension(Extension::from_value(
                false,
                &AuthorityKeyIdentifier {
                    key_identifier: Some(key_id(spec.signer)),
                    authority_cert_issuer: None,
                    authority_cert_serial_number: None,
                },
            ));
        }
    }
    if matches!(spec.profile, Profile::Leaf | Profile::LeafNoIds) {
        builder = builder.extension(Extension::from_value(
            false,
            &SubjectAltName(vec![GeneralName::DnsName("leaf.example".into())]),
        ));
    }
    for extension in spec.extra {
        builder = builder.extension(extension);
    }
    let signer = ed25519(spec.signer);
    builder
        .sign_deterministic(
            &signer,
            Algorithm::for_key(signer.algorithm(), None).expect("algorithm"),
        )
        .expect("sign")
}

/// Writes pki.sh's certificates into `dir`. The weak leaf's RSA-1024 key
/// comes from `oracle`.
fn write_notes_pki(oracle: &Oracle, dir: &Path) {
    let (root, int, leaf, other, me, int2) = (1, 2, 3, 4, 5, 6);
    let leaf_profile = |mut spec: Spec| {
        spec.profile = Profile::Leaf;
        spec
    };
    let period = |mut spec: Spec, period: usize| {
        spec.period = period;
        spec
    };
    let extra = |mut spec: Spec, extension: Extension| {
        spec.extra.push(extension);
        spec
    };
    let client = || {
        Extension::from_value(
            false,
            &ExtendedKeyUsage(vec![ExtendedKeyUsage::CLIENT_AUTH]),
        )
    };
    let critical = || {
        Extension::new(
            ObjectIdentifier::from_dotted("1.2.3.4"),
            true,
            vec![0x05, 0x00],
        )
        .expect("extension")
    };
    let policies = |list: &[&str]| {
        Extension::from_value(
            false,
            &CertificatePolicies(
                list.iter()
                    .map(|policy| PolicyInformation {
                        policy: policy.parse().expect("policy"),
                        qualifiers: Vec::new(),
                    })
                    .collect(),
            ),
        )
    };
    let not_ca = |mut spec: Spec| {
        spec.basic = Some(BasicConstraints {
            ca: false,
            path_len_constraint: None,
        });
        spec.usage = Some(KeyUsage::KEY_CERT_SIGN);
        spec
    };
    let no_cert_sign = |mut spec: Spec| {
        spec.usage = Some(KeyUsage::DIGITAL_SIGNATURE);
        spec
    };
    let weak_key = {
        let key_file = dir.join("weak.key");
        let status = oracle
            .command()
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:1024",
                "-out",
            ])
            .arg(&key_file)
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .status_in_time()
            .expect("genpkey");
        assert!(status.success());
        PrivateKey::from_pem(&fs::read(&key_file).expect("key"))
            .expect("rsa key")
            .public_key()
    };
    let weak = |mut spec: Spec| {
        spec.public_key = Some(weak_key.clone());
        spec
    };
    let nc = Extension::from_value(
        true,
        &NameConstraints {
            permitted: vec![GeneralSubtree {
                base: GeneralName::DnsName("allowed.example".into()),
                minimum: 0,
                maximum: None,
            }],
            excluded: Vec::new(),
        },
    );
    let specs = vec![
        spec("root.pem", "root", "root", root, root),
        spec("int.pem", "int", "root", int, root),
        leaf_profile(spec("leaf.pem", "leaf", "int", leaf, int)),
        period(spec("root-old.pem", "root", "root", root, root), 1),
        period(spec("int-old.pem", "int", "root", int, root), 1),
        period(
            leaf_profile(spec("leaf-old.pem", "leaf", "int", leaf, int)),
            1,
        ),
        period(
            leaf_profile(spec("leaf-new.pem", "leaf", "int", leaf, int)),
            2,
        ),
        period(spec("int-new.pem", "int", "root", int, root), 2),
        not_ca(spec("int-noca.pem", "int", "root", int, root)),
        no_cert_sign(spec("int-noku.pem", "int", "root", int, root)),
        period(
            not_ca(spec("int-noca-old.pem", "int", "root", int, root)),
            1,
        ),
        {
            let mut spec = spec("int-pl0.pem", "int", "root", int, root);
            spec.basic = Some(BasicConstraints {
                ca: true,
                path_len_constraint: Some(0),
            });
            spec
        },
        spec("int2.pem", "int2", "int", int2, int),
        leaf_profile(spec("leaf2.pem", "leaf", "int2", leaf, int2)),
        period(
            leaf_profile(spec("leaf2-old.pem", "leaf", "int2", leaf, int2)),
            1,
        ),
        extra(
            leaf_profile(spec("leaf-crit.pem", "leaf", "int", leaf, int)),
            critical(),
        ),
        period(
            extra(
                leaf_profile(spec("leaf-crit-old.pem", "leaf", "int", leaf, int)),
                critical(),
            ),
            1,
        ),
        extra(
            leaf_profile(spec("leaf-client.pem", "leaf", "int", leaf, int)),
            client(),
        ),
        period(
            extra(
                leaf_profile(spec("leaf-client-old.pem", "leaf", "int", leaf, int)),
                client(),
            ),
            1,
        ),
        extra(
            extra(
                leaf_profile(spec("leaf-crit-client.pem", "leaf", "int", leaf, int)),
                client(),
            ),
            critical(),
        ),
        {
            let mut spec = spec("leaf-badsig.pem", "leaf", "int", leaf, other);
            spec.profile = Profile::LeafNoIds;
            spec
        },
        {
            let mut spec = spec("leaf-badsig-old.pem", "leaf", "int", leaf, other);
            spec.profile = Profile::LeafNoIds;
            spec.period = 1;
            spec
        },
        {
            let mut spec = spec("leaf-badsig-client.pem", "leaf", "int", leaf, other);
            spec.profile = Profile::LeafNoIds;
            spec.extra.push(client());
            spec
        },
        leaf_profile(spec("self.pem", "self", "self", me, me)),
        period(
            leaf_profile(spec("self-old.pem", "self", "self", me, me)),
            1,
        ),
        extra(spec("int-nc.pem", "int", "root", int, root), nc.clone()),
        leaf_profile(spec("leaf-nc.pem", "leaf", "int", leaf, int)),
        period(
            leaf_profile(spec("leaf-nc-old.pem", "leaf", "int", leaf, int)),
            1,
        ),
        extra(
            leaf_profile(spec("leaf-nc-pol.pem", "leaf", "int", leaf, int)),
            policies(&["1.2.3.4.5"]),
        ),
        extra(
            leaf_profile(spec("leaf-pol.pem", "leaf", "int", leaf, int)),
            policies(&["1.2.3.4.5"]),
        ),
        extra(
            leaf_profile(spec("leaf-pol2.pem", "leaf", "int", leaf, int)),
            policies(&["1.2.3.4.5", "1.2.3.4.6"]),
        ),
        extra(
            spec("int-anypol.pem", "int", "root", int, root),
            policies(&["2.5.29.32.0"]),
        ),
        weak(leaf_profile(spec(
            "leaf-weak.pem",
            "leaf",
            "int",
            leaf,
            int,
        ))),
        period(
            weak(leaf_profile(spec(
                "leaf-weak-old.pem",
                "leaf",
                "int",
                leaf,
                int,
            ))),
            1,
        ),
        extra(
            weak(leaf_profile(spec(
                "leaf-weak-client.pem",
                "leaf",
                "int",
                leaf,
                int,
            ))),
            client(),
        ),
        period(
            extra(
                leaf_profile(spec("leaf-new-client.pem", "leaf", "int", leaf, int)),
                client(),
            ),
            2,
        ),
        extra(
            leaf_profile(spec("leaf-polq.pem", "leaf", "int", leaf, int)),
            Extension::from_value(
                true,
                &CertificatePolicies(vec![
                    PolicyInformation {
                        policy: "1.2.3.4.5".parse().expect("policy"),
                        qualifiers: vec![PolicyQualifier {
                            id: ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.2.1"),
                            qualifier: Any::new(Tag::IA5_STRING, b"https://cps.example/"),
                        }],
                    },
                    PolicyInformation {
                        policy: "1.2.3.4.6".parse().expect("policy"),
                        qualifiers: Vec::new(),
                    },
                ]),
            ),
        ),
        extra(
            extra(
                leaf_profile(spec("selfc.pem", "selfc", "selfc", 7, 7)),
                client(),
            ),
            critical(),
        ),
    ];
    for spec in specs {
        let file = spec.file;
        let certificate = build(spec);
        fs::write(dir.join(file), certificate.to_pem()).expect("write");
    }
    for (file, seed) in [("leaf.key", leaf), ("self.key", me)] {
        fs::write(dir.join(file), ed25519(seed).to_pem().as_bytes()).expect("key");
    }
}

/// Every run of the study's `rules*.txt`, by its label: `openssl verify`
/// arguments in the PKI's folder.
const NOTES_RUNS: &[(&str, &str)] = &[
    (
        "baseline",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem leaf.pem",
    ),
    (
        "leaf-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem leaf-old.pem",
    ),
    (
        "int-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int-old.pem leaf.pem",
    ),
    (
        "root-expired",
        "-CAfile root-old.pem -attime 1780272000 -untrusted int.pem leaf.pem",
    ),
    (
        "all-expired",
        "-CAfile root-old.pem -attime 1780272000 -untrusted int-old.pem leaf-old.pem",
    ),
    (
        "leaf-not-yet",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem leaf-new.pem",
    ),
    (
        "int-not-yet",
        "-CAfile root.pem -attime 1780272000 -untrusted int-new.pem leaf.pem",
    ),
    (
        "all-not-yet",
        "-CAfile root.pem -attime 1 -untrusted int.pem leaf.pem",
    ),
    (
        "int-not-yet-leaf-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int-new.pem leaf-old.pem",
    ),
    (
        "int-noca",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noca.pem leaf.pem",
    ),
    (
        "int-noca-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noca-old.pem leaf.pem",
    ),
    (
        "int-noku",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noku.pem leaf.pem",
    ),
    (
        "pathlen",
        "-CAfile root.pem -attime 1780272000 -untrusted int-pl0.pem -untrusted int2.pem leaf2.pem",
    ),
    (
        "crit",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem leaf-crit.pem",
    ),
    (
        "crit-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem leaf-crit-old.pem",
    ),
    (
        "purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -purpose sslserver leaf-client.pem",
    ),
    (
        "purpose-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -purpose sslserver leaf-client-old.pem",
    ),
    (
        "badsig",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem leaf-badsig.pem",
    ),
    (
        "badsig-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem leaf-badsig-old.pem",
    ),
    (
        "hostname",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_hostname other.example leaf.pem",
    ),
    (
        "hostname-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_hostname other.example leaf-old.pem",
    ),
    (
        "hostname-purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_hostname other.example -purpose sslserver leaf-client.pem",
    ),
    (
        "email-ip",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_email a@b.example -verify_ip 10.0.0.1 leaf.pem",
    ),
    ("no-issuer", "-CAfile root.pem -attime 1780272000 leaf.pem"),
    (
        "no-issuer-expired",
        "-CAfile root.pem -attime 1780272000 leaf-old.pem",
    ),
    ("no-root", "-CAfile int.pem -attime 1780272000 leaf.pem"),
    (
        "partial",
        "-CAfile int.pem -attime 1780272000 -partial_chain leaf.pem",
    ),
    (
        "self-signed",
        "-CAfile root.pem -attime 1780272000 self.pem",
    ),
    (
        "self-signed-expired",
        "-CAfile root.pem -attime 1780272000 self-old.pem",
    ),
    (
        "self-in-chain",
        "-CAfile leaf.pem -attime 1780272000 -untrusted int.pem -untrusted root.pem leaf.pem",
    ),
    (
        "depth",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_depth 0 leaf.pem",
    ),
    (
        "depth-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_depth 0 leaf-old.pem",
    ),
    (
        "nc",
        "-CAfile root.pem -attime 1780272000 -untrusted int-nc.pem leaf-nc.pem",
    ),
    (
        "nc-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int-nc.pem leaf-nc-old.pem",
    ),
    (
        "policy",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -explicit_policy leaf-pol.pem",
    ),
    (
        "policy-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -explicit_policy leaf-old.pem",
    ),
    (
        "ignore-critical",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -ignore_critical leaf-crit.pem",
    ),
    (
        "no-check-time",
        "-CAfile root.pem -attime 1780272000 -untrusted int-old.pem -no_check_time leaf-old.pem",
    ),
    (
        "two-files",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem leaf-old.pem leaf.pem",
    ),
    (
        "two-files-badfirst",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem missing.pem leaf-old.pem",
    ),
    (
        "verbose",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verbose leaf-old.pem",
    ),
    (
        "show-chain-fail",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -show_chain leaf-old.pem",
    ),
    (
        "show-chain-ok",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -show_chain leaf.pem",
    ),
    (
        "int-noku-leaf-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noku.pem leaf-old.pem",
    ),
    (
        "pathlen-leaf-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int-pl0.pem -untrusted int2.pem leaf2-old.pem",
    ),
    (
        "no-root-leaf-expired",
        "-CAfile int.pem -attime 1780272000 leaf-old.pem",
    ),
    (
        "self-in-chain-expired",
        "-CAfile leaf-old.pem -attime 1780272000 -untrusted int.pem -untrusted root.pem leaf-old.pem",
    ),
    (
        "nc-and-policy",
        "-CAfile root.pem -attime 1780272000 -untrusted int-nc.pem -explicit_policy leaf-nc-pol.pem",
    ),
    (
        "ip",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_ip 10.0.0.1 leaf.pem",
    ),
    (
        "ip-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_ip 10.0.0.1 leaf-old.pem",
    ),
    (
        "email-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_email a@b.example leaf-old.pem",
    ),
    (
        "weak",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -auth_level 2 leaf-weak.pem",
    ),
    (
        "weak-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -auth_level 2 leaf-weak-old.pem",
    ),
    (
        "crit-and-purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -purpose sslserver leaf-crit-client.pem",
    ),
    (
        "int-noca-leaf-crit",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noca.pem leaf-crit.pem",
    ),
    (
        "int-noca-leaf-purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noca.pem -purpose sslserver leaf-client.pem",
    ),
    (
        "int-expired-leaf-purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int-old.pem -purpose sslserver leaf-client.pem",
    ),
    (
        "nc-hostname",
        "-CAfile root.pem -attime 1780272000 -untrusted int-nc.pem -verify_hostname other.example leaf-nc.pem",
    ),
    (
        "weak-hostname",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -auth_level 2 -verify_hostname other.example leaf-weak.pem",
    ),
    (
        "purpose-weak",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -auth_level 2 -purpose sslclient leaf-weak.pem",
    ),
    (
        "no-issuer-purpose",
        "-CAfile root.pem -attime 1780272000 -purpose sslserver leaf-client.pem",
    ),
    (
        "self-signed-purpose",
        "-CAfile root.pem -attime 1780272000 -purpose sslclient self.pem",
    ),
    (
        "depth-purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_depth 0 -purpose sslserver leaf-client.pem",
    ),
    (
        "badsig-purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -purpose sslclient leaf-badsig.pem",
    ),
    (
        "hostname-email",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -verify_email a@b.example -verify_hostname other.example leaf.pem",
    ),
    (
        "weak-purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -auth_level 2 -purpose sslserver leaf-weak-client.pem",
    ),
    (
        "badsig-purpose2",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -purpose sslserver leaf-badsig-client.pem",
    ),
    (
        "purpose-not-yet",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -purpose sslserver leaf-new-client.pem",
    ),
    (
        "policy-user",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -policy 1.2.3.4.9 -explicit_policy leaf-pol2.pem",
    ),
    (
        "policy-ok",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -policy 1.2.3.4.5 -explicit_policy leaf-pol2.pem",
    ),
    (
        "policy-ok-verbose",
        "-CAfile root.pem -attime 1780272000 -untrusted int.pem -policy 1.2.3.4.5 -explicit_policy -policy_print leaf-pol2.pem",
    ),
    (
        "int-noca-and-noku",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noku.pem -untrusted int-noca.pem leaf.pem",
    ),
    (
        "int-noku-leaf-purpose",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noku.pem -purpose sslserver leaf-client-old.pem",
    ),
    (
        "weak-int-noca",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noca.pem -auth_level 2 leaf-weak.pem",
    ),
    (
        "self-hostname",
        "-CAfile root.pem -attime 1780272000 -verify_hostname other.example self.pem",
    ),
    (
        "self-old-hostname",
        "-CAfile root.pem -attime 1780272000 -verify_hostname other.example self-old.pem",
    ),
    (
        "hostname-int-noca",
        "-CAfile root.pem -attime 1780272000 -untrusted int-noca.pem -verify_hostname other.example leaf.pem",
    ),
    (
        "nc-int-expired",
        "-CAfile root.pem -attime 1780272000 -untrusted int-nc.pem -attime 1780272000 leaf-nc.pem",
    ),
    (
        "policy-chain-ok",
        "-CAfile root.pem -attime 1780272000 -untrusted int-anypol.pem -explicit_policy leaf-pol2.pem",
    ),
    (
        "policy-print-ok",
        "-CAfile root.pem -attime 1780272000 -untrusted int-anypol.pem -explicit_policy -policy_print leaf-pol2.pem",
    ),
    (
        "policy-user-miss",
        "-CAfile root.pem -attime 1780272000 -untrusted int-anypol.pem -explicit_policy -policy 1.2.3.4.9 leaf-pol2.pem",
    ),
    (
        "policy-user-miss-print",
        "-CAfile root.pem -attime 1780272000 -untrusted int-anypol.pem -explicit_policy -policy 1.2.3.4.9 -policy_print leaf-pol2.pem",
    ),
    (
        "self-check-ss-sig",
        "-CAfile self.pem -check_ss_sig -attime 1780272000 self.pem",
    ),
    (
        "self-check-ss-sig-partial",
        "-CAfile self.pem -check_ss_sig -partial_chain -attime 1780272000 self.pem",
    ),
    (
        "self-signed-purpose-critical",
        "-CAfile root.pem -attime 1780272000 -purpose sslserver selfc.pem",
    ),
    (
        "self-signed-purpose-hostname",
        "-CAfile root.pem -attime 1780272000 -purpose sslserver -ignore_critical -verify_hostname other.example selfc.pem",
    ),
    (
        "policy-qualifiers-print",
        "-CAfile root.pem -attime 1780272000 -untrusted int-anypol.pem -policy 1.2.3.4.5 -policy 1.2.3.4.6 -policy_print leaf-polq.pem",
    ),
    (
        "policy-user-hit-print",
        "-CAfile root.pem -attime 1780272000 -untrusted int-anypol.pem -explicit_policy -policy 1.2.3.4.5 -policy_print leaf-pol2.pem",
    ),
];

/// Runs of the notes that differ, with the rule: the label and the rule.
const NOTES_DIFFERENCES: &[(&str, &str)] = &[
    (
        "policy-chain-ok",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set (x509_path_fixtures.rs)",
    ),
    (
        "policy-print-ok",
        "RFC 5280 6.1.1 (c): the user-initial-policy-set is anyPolicy unless -policy names others; OpenSSL starts from an empty set (x509_path_fixtures.rs)",
    ),
];

fn scratch(oracle: &Oracle, test: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("x509_report")
        .join(format!("{major}.{minor}.{patch}"))
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

#[test]
fn notes_chains_report_like_verify() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_report: no oracle");
        return;
    }
    let mut unexplained = Vec::new();
    let mut used = vec![false; NOTES_DIFFERENCES.len()];
    for oracle in &oracles {
        let dir = scratch(oracle, "notes");
        write_notes_pki(oracle, &dir);
        let (mut agree, mut compared, mut skipped) = (0, 0, 0);
        for (label, line) in NOTES_RUNS {
            let args: Vec<&str> = line.split(' ').collect();
            for target in targets(&args) {
                if !dir.join(target).exists() {
                    continue;
                }
                let inputs = match inputs(&dir, &args, target) {
                    Ok(inputs) => inputs,
                    Err(skip) => {
                        skipped += 1;
                        let reason = match skip {
                            Skip::Unsupported(option) => option,
                            Skip::Refused => "oxi-ssl refuses the input",
                        };
                        println!("{}\t{label}\t{target}\tskipped: {reason}", oracle.version);
                        continue;
                    }
                };
                let theirs = oracle_errors(oracle, &dir, &args, target);
                let report = verify_report(
                    &inputs.target,
                    &inputs.intermediates,
                    &inputs.store,
                    &inputs.options,
                    Continuation::Verify,
                );
                let ours = Some(report_errors(&report));
                for event in report.events() {
                    let policy = matches!(event, VerifyEvent::Failed(error) if error.code() == 43);
                    assert_eq!(
                        report.certificate(event).is_none(),
                        policy,
                        "{label}: {event:?} names a certificate unless it is 43, which openssl verify prints without a subject"
                    );
                }
                compared += 1;
                println!(
                    "{}\t{label}\t{target}\toracle {}\toxi-ssl {}",
                    oracle.release.0,
                    show(&theirs),
                    show(&ours)
                );
                if theirs == ours {
                    agree += 1;
                    continue;
                }
                match NOTES_DIFFERENCES.iter().position(|(name, _)| name == label) {
                    Some(index) => used[index] = true,
                    None => unexplained.push(format!(
                        "{} {label} {target}: oracle {} oxi-ssl {}",
                        oracle.version,
                        show(&theirs),
                        show(&ours)
                    )),
                }
            }
        }
        eprintln!(
            "{}: notes runs: {agree} of {compared} agree, {skipped} skipped",
            oracle.version
        );
    }
    assert!(unexplained.is_empty(), "{unexplained:#?}");
    let stale: Vec<_> = NOTES_DIFFERENCES
        .iter()
        .zip(&used)
        .filter(|(_, used)| !**used)
        .collect();
    assert!(
        stale.is_empty(),
        "differences that no longer occur: {stale:?}"
    );
}

// ---------------------------------------------------------------------
// The path-validation fixtures.

struct Run {
    case: String,
    args: String,
}

/// The variants each fixture run is also made in, so that a failure is
/// followed by a later one and whether `verify` prints that shows whether
/// it goes on: every certificate expired (2100-01-01, after every
/// notAfter), so the signature stage fails on each date; and a policy no
/// certificate asserts under `-explicit_policy`, so the policy stage fails
/// last with 43.
const VARIANTS: [(&str, &str); 3] = [
    ("", ""),
    ("expired", " -attime 4102444800"),
    ("policy", " -explicit_policy -policy 1.2.3.999"),
];

fn fixture_root(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("x509-path")
}

fn fixture_runs() -> Vec<Run> {
    let path = fixture_root("4.1.1").join("verdicts.tsv");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    text.lines()
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            Run {
                case: fields[0].to_string(),
                args: fields[1].to_string(),
            }
        })
        .collect()
}

/// Every fixture run in every variant, the variant's options put before
/// the target.
fn variant_runs() -> Vec<Run> {
    let mut runs = Vec::new();
    for (name, extra) in VARIANTS {
        for run in fixture_runs() {
            let args = match run.args.rsplit_once(' ') {
                Some((options, target)) if !extra.is_empty() => {
                    format!("{options}{extra} {target}")
                }
                _ => run.args.clone(),
            };
            let case = if name.is_empty() {
                run.case
            } else {
                format!("{}#{name}", run.case)
            };
            runs.push(Run { case, args });
        }
    }
    runs
}

/// The folder of a run's case, without its variant.
fn case_dir(root: &Path, case: &str) -> PathBuf {
    root.join(case.split('#').next().unwrap_or(case))
}

/// What the oracles' sequences show about going on past each error: for
/// each code, the runs where another error followed it, and the runs of
/// the policy variant where it was printed last though 43 was still due.
#[derive(Default)]
struct Evidence {
    continued: BTreeMap<u32, usize>,
    stopped: BTreeMap<u32, usize>,
}

impl Evidence {
    fn add(&mut self, case: &str, errors: &[(u32, usize)]) {
        for (index, (code, _)) in errors.iter().enumerate() {
            if index + 1 < errors.len() {
                *self.continued.entry(*code).or_default() += 1;
            } else if case.ends_with("#policy") && *code != 43 {
                *self.stopped.entry(*code).or_default() += 1;
            }
        }
    }

    fn print(&self, version: &str) {
        let mut codes: Vec<u32> = self
            .continued
            .keys()
            .chain(self.stopped.keys())
            .copied()
            .collect();
        codes.sort_unstable();
        codes.dedup();
        let cells: Vec<String> = codes
            .iter()
            .map(|code| {
                format!(
                    "{code}: on {} stop {}",
                    self.continued.get(code).copied().unwrap_or(0),
                    self.stopped.get(code).copied().unwrap_or(0)
                )
            })
            .collect();
        eprintln!("{version}: going on past each error: {}", cells.join(", "));
    }
}

fn version_dir(oracle: &Oracle) -> &'static str {
    if oracle.release.0 >= 4 {
        "4.1.1"
    } else {
        "3.5.10"
    }
}

#[test]
fn fixtures_report_like_verify() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_report: no oracle");
        return;
    }
    let runs = variant_runs();
    let mut unexplained = Vec::new();
    let mut used = vec![false; DIFFERENCES.len()];
    for oracle in &oracles {
        let root = fixture_root(version_dir(oracle));
        let mut evidence = Evidence::default();
        let results = parallel(runs.len(), |index| {
            let run = &runs[index];
            let dir = case_dir(&root, &run.case);
            let args: Vec<&str> = run.args.split(' ').collect();
            let target = *targets(&args).last().expect("target");
            let inputs = match inputs(&dir, &args, target) {
                Ok(inputs) => inputs,
                Err(skip) => return Err(skip),
            };
            let report = verify_report(
                &inputs.target,
                &inputs.intermediates,
                &inputs.store,
                &inputs.options,
                Continuation::Verify,
            );
            Ok((
                oracle_errors(oracle, &dir, &args, target),
                Some(report_errors(&report)),
            ))
        });
        let (mut agree, mut first_differs, mut differ, mut skipped) = (0, 0, 0, 0);
        for (run, result) in runs.iter().zip(results) {
            let Ok((theirs, ours)) = result else {
                skipped += 1;
                continue;
            };
            if let Some(errors) = &theirs {
                evidence.add(&run.case, errors);
            }
            println!(
                "{}\t{}\t{}\toracle {}\toxi-ssl {}",
                oracle.release.0,
                run.case,
                run.args,
                show(&theirs),
                show(&ours)
            );
            if theirs == ours {
                agree += 1;
                continue;
            }
            let first = |errors: &Errors| errors.as_ref().map(|list| list.first().copied());
            if first(&theirs) != first(&ours) {
                first_differs += 1;
                continue;
            }
            differ += 1;
            let explained = DIFFERENCES.iter().position(|(version, case, word, _)| {
                (*version == "*" || oracle.version.contains(version))
                    && (*case == run.case || run.case.starts_with(&format!("{case}#")))
                    && run.args.contains(word)
            });
            match explained {
                Some(index) => used[index] = true,
                None => unexplained.push(format!(
                    "{}\t{}\t{}\toracle {}\toxi-ssl {}",
                    oracle.version,
                    run.case,
                    run.args,
                    show(&theirs),
                    show(&ours)
                )),
            }
        }
        eprintln!(
            "{}: fixture runs: {agree} agree, {differ} differ after the first error, {first_differs} differ in the first error (x509_path_fixtures.rs), {skipped} skipped",
            oracle.version
        );
        evidence.print(&oracle.version);
    }
    for line in &unexplained {
        println!("unexplained: {line}");
    }
    assert!(unexplained.is_empty(), "{} unexplained", unexplained.len());
    let ran = |version: &str| {
        version == "*"
            || oracles
                .iter()
                .any(|oracle| oracle.version.contains(version))
    };
    let stale: Vec<_> = DIFFERENCES
        .iter()
        .zip(&used)
        .filter(|((version, ..), used)| !**used && ran(version))
        .collect();
    assert!(
        stale.is_empty(),
        "differences that no longer occur: {stale:?}"
    );
}

// ---------------------------------------------------------------------
// The chain `-show_chain` prints and the sets `-policy_print` prints.

/// What `openssl verify -show_chain -policy_print` prints besides the
/// errors: each chain line, and the policy block.
#[derive(Debug, Default, PartialEq, Eq)]
struct Printed {
    chain: Vec<String>,
    policies: Option<(bool, Vec<String>, Vec<String>)>,
}

/// The chain lines and policy block of one oracle run.
fn oracle_printed(oracle: &Oracle, dir: &Path, args: &[&str], target: &str) -> Printed {
    let positions = target_positions(args);
    let output = oracle
        .command()
        .arg("verify")
        .args(
            args.iter()
                .enumerate()
                .filter(|(index, _)| !positions.contains(index))
                .map(|(_, arg)| *arg),
        )
        .args(["-show_chain", "-policy_print", target])
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::null())
        .output_in_time()
        .expect("verify");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let chain = stdout
        .lines()
        .filter(|line| line.starts_with("depth="))
        .map(str::to_string)
        .collect();
    let mut policies = None;
    let (mut explicit, mut authority, mut user) = (false, Vec::new(), Vec::new());
    let mut seen = false;
    let mut in_user = false;
    for line in stderr.lines() {
        if let Some(value) = line.strip_prefix("Require explicit Policy: ") {
            explicit = value == "True";
            seen = true;
        } else if line.starts_with("Authority Policies:") {
            in_user = false;
        } else if line.starts_with("User Policies:") {
            in_user = true;
        } else if let Some(policy) = line.strip_prefix("  Policy: ") {
            if in_user {
                user.push(policy.to_string());
            } else {
                authority.push(policy.to_string());
            }
        } else if let Some(detail) = line.strip_prefix("    ") {
            let list = if in_user { &mut user } else { &mut authority };
            if let Some(last) = list.last_mut() {
                last.push('|');
                last.push_str(detail.trim_start());
            }
        }
    }
    if seen {
        policies = Some((explicit, authority, user));
    }
    Printed { chain, policies }
}

/// What the report says `-show_chain` and `-policy_print` print: the chain
/// when it verified, and the policy sets when the oracle prints them.
fn report_printed(report: &VerifyReport, with_policies: bool) -> Printed {
    let chain = if report.result().is_ok() {
        report
            .chain()
            .iter()
            .enumerate()
            .map(|(depth, entry)| {
                let name = entry
                    .certificate()
                    .subject()
                    .print(NameFlags::DEFAULT, NameContext::Indented(0));
                let untrusted = if entry.untrusted() {
                    " (untrusted)"
                } else {
                    ""
                };
                format!(
                    "depth={depth}: {}{untrusted}",
                    String::from_utf8_lossy(&name)
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let text = |valid: &ValidPolicy| {
        let oid = valid.policy();
        let mut line =
            object_name(oid).map_or_else(|| oid.to_string(), |(_, long)| long.to_string());
        line.push_str(if valid.critical() {
            "|Critical"
        } else {
            "|Non Critical"
        });
        if valid.qualifiers().is_empty() {
            line.push_str("|No Qualifiers");
        }
        for qualifier in valid.qualifiers() {
            if qualifier.id == ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.2.1") {
                line.push_str("|CPS: ");
                line.push_str(&String::from_utf8_lossy(qualifier.qualifier.contents()));
            } else {
                line.push_str("|User Notice:");
            }
        }
        line
    };
    let policies = report.policies().filter(|_| with_policies).map(|sets| {
        (
            sets.require_explicit(),
            sets.authority().iter().map(text).collect(),
            sets.user().iter().map(text).collect(),
        )
    });
    Printed { chain, policies }
}

/// Runs where the printed policy sets differ: the case folder or notes
/// label, and the rule.
const POLICY_DIFFERENCES: &[(&str, &str)] = &[
    ("policy/all-p1", POLICY_START),
    ("policy/mapping", POLICY_START),
    ("policy/any-policy-int", POLICY_START),
    ("policy/root-none", POLICY_START),
    ("policy/root-other", POLICY_START),
];

#[test]
fn show_chain_and_policy_print_match() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_report: no oracle");
        return;
    }
    let mut unexplained = Vec::new();
    let mut used = vec![false; POLICY_DIFFERENCES.len()];
    for oracle in &oracles {
        let notes = scratch(oracle, "printed");
        write_notes_pki(oracle, &notes);
        let mut runs: Vec<(String, PathBuf, String)> = NOTES_RUNS
            .iter()
            .map(|(label, args)| ((*label).to_string(), notes.clone(), (*args).to_string()))
            .collect();
        let root = fixture_root(version_dir(oracle));
        runs.extend(
            fixture_runs()
                .into_iter()
                .map(|run| (run.case.clone(), root.join(&run.case), run.args)),
        );
        let results = parallel(runs.len(), |index| {
            let (label, dir, args) = &runs[index];
            let args: Vec<&str> = args.split(' ').collect();
            let target = *targets(&args).last()?;
            let inputs = inputs(dir, &args, target).ok()?;
            let report = verify_report(
                &inputs.target,
                &inputs.intermediates,
                &inputs.store,
                &inputs.options,
                Continuation::Verify,
            );
            let theirs = oracle_printed(oracle, dir, &args, target);
            let ours = report_printed(&report, theirs.policies.is_some());
            let verdicts_agree = oracle_errors(oracle, dir, &args, target)
                .is_some_and(|errors| errors == report_errors(&report));
            Some((label.clone(), verdicts_agree, theirs, ours))
        });
        let (mut chains, mut chains_agree, mut sets, mut sets_agree) = (0, 0, 0, 0);
        for (label, verdicts_agree, theirs, ours) in results.into_iter().flatten() {
            if !verdicts_agree {
                continue;
            }
            if !theirs.chain.is_empty() {
                chains += 1;
                if theirs.chain == ours.chain {
                    chains_agree += 1;
                } else {
                    unexplained.push(format!(
                        "{} {label}: chain {:?} / {:?}",
                        oracle.release.0, theirs.chain, ours.chain
                    ));
                }
            }
            if theirs.policies.is_some() {
                sets += 1;
                println!(
                    "{}\t{label}\toracle {:?}\toxi-ssl {:?}",
                    oracle.release.0, theirs.policies, ours.policies
                );
                if theirs.policies == ours.policies {
                    sets_agree += 1;
                } else {
                    match POLICY_DIFFERENCES
                        .iter()
                        .position(|(case, _)| *case == label)
                    {
                        Some(index) => used[index] = true,
                        None => unexplained.push(format!(
                            "{} {label}: policies {:?} / {:?}",
                            oracle.release.0, theirs.policies, ours.policies
                        )),
                    }
                }
            }
        }
        eprintln!(
            "{}: -show_chain {chains_agree} of {chains} chains agree, -policy_print {sets_agree} of {sets} agree",
            oracle.version
        );
    }
    for line in &unexplained {
        println!("unexplained: {line}");
    }
    assert!(unexplained.is_empty(), "{} unexplained", unexplained.len());
    let stale: Vec<_> = POLICY_DIFFERENCES
        .iter()
        .zip(&used)
        .filter(|(_, used)| !**used)
        .collect();
    assert!(
        stale.is_empty(),
        "differences that no longer occur: {stale:?}"
    );
}

/// The verify unit's findings against the library, each run through both
/// oracles with `-show_chain -policy_print` and compared in its errors, its
/// chain with the `(untrusted)` marks, and its policy sets:
///
/// - under `-partial_chain`, a target the store holds is the trust anchor,
///   and the path still goes on above it as far as its issuers go: to a
///   store certificate, which then anchors it, or to where the issuers run
///   out, every certificate above checked for its signature and dates;
/// - a trust anchor that only its trust settings make one keeps its
///   validity period unchecked, which `-partial_chain` checks;
/// - a path of the trust anchor alone prints no explicit-policy
///   requirement and two empty sets.
#[test]
fn partial_chains_trusted_intermediates_and_lone_anchors_match_the_oracles() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_report: no oracle");
        return;
    }
    const NOW: &str = "-attime 1780272000";
    const LATER: &str = "-attime 4102444800";
    let mut compared = 0;
    for oracle in &oracles {
        let fixtures = fixture_root(version_dir(oracle));
        let chain = fixtures.join("chain/ed25519");
        let read = |name: &str| {
            fs::read_to_string(chain.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"))
        };
        let (root, int, leaf) = (read("trusted.pem"), read("untrusted.pem"), read("leaf.pem"));
        let dir = scratch(oracle, "partial-chain");
        // (folder, store, intermediates, target)
        let scenarios: [(&str, Vec<&str>, Vec<&str>, &str); 7] = [
            ("leaf-alone", vec![&leaf], vec![], &leaf),
            ("leaf-int", vec![&leaf], vec![&int], &leaf),
            ("leaf-int-root", vec![&leaf], vec![&int, &root], &leaf),
            ("leaf-root-int", vec![&leaf, &root], vec![&int], &leaf),
            ("leaf-and-int", vec![&leaf, &int], vec![], &leaf),
            ("int-and-root-target-int", vec![&int, &root], vec![], &int),
            ("int-root-target-leaf", vec![&int, &root], vec![], &leaf),
        ];
        let mut runs: Vec<(PathBuf, String)> = Vec::new();
        for (name, trusted, untrusted, target) in &scenarios {
            let case = dir.join(name);
            fs::create_dir_all(&case).expect("dir");
            fs::write(case.join("trusted.pem"), trusted.concat()).expect("trusted");
            fs::write(case.join("target.pem"), target).expect("target");
            let mut args = String::from("-CAfile trusted.pem -no-CApath -no-CAstore");
            if !untrusted.is_empty() {
                fs::write(case.join("untrusted.pem"), untrusted.concat()).expect("untrusted");
                args.push_str(" -untrusted untrusted.pem");
            }
            for time in [NOW, LATER] {
                for partial in ["", " -partial_chain"] {
                    runs.push((case.clone(), format!("{args} {time}{partial} target.pem")));
                }
            }
        }
        for case in ["trust/int-trust-any", "trust/int-trust-server"] {
            for extra in ["", " -purpose sslserver", " -partial_chain"] {
                runs.push((
                    fixtures.join(case),
                    format!("-CAfile trusted.pem -no-CApath -no-CAstore {LATER}{extra} leaf.pem"),
                ));
            }
        }
        for (case, partial) in [
            ("issuer/self-signed-leaf-trusted", ""),
            ("issuer/leaf-trusted", " -partial_chain"),
        ] {
            for policy in [
                " -explicit_policy -policy 1.2.3.999",
                " -policy_check",
                " -policy 1.2.3.4",
            ] {
                runs.push((
                    fixtures.join(case),
                    format!(
                        "-CAfile trusted.pem -no-CApath -no-CAstore {NOW}{partial}{policy} leaf.pem"
                    ),
                ));
            }
        }
        for (dir, args) in &runs {
            let args: Vec<&str> = args.split(' ').collect();
            let target = *targets(&args).last().expect("target");
            let Ok(inputs) = inputs(dir, &args, target) else {
                panic!("{}: inputs", dir.display());
            };
            let report = verify_report(
                &inputs.target,
                &inputs.intermediates,
                &inputs.store,
                &inputs.options,
                Continuation::Verify,
            );
            let label = format!("{} {} {}", oracle.version, dir.display(), args.join(" "));
            assert_eq!(
                oracle_errors(oracle, dir, &args, target),
                Some(report_errors(&report)),
                "{label}"
            );
            let theirs = oracle_printed(oracle, dir, &args, target);
            let ours = report_printed(&report, theirs.policies.is_some());
            assert_eq!(theirs, ours, "{label}");
            compared += 1;
        }
    }
    eprintln!("{compared} runs agree in errors, chain and policy sets");
}

// ---------------------------------------------------------------------
// verify's error is the report's first event.

/// Checks the report against `verify` under every continuation, and
/// gives a description of each disagreement.
fn check_first_event(inputs: &Inputs) -> Option<String> {
    let verdict = verify(
        &inputs.target,
        &inputs.intermediates,
        &inputs.store,
        &inputs.options,
    );
    for continuation in [
        Continuation::Stop,
        Continuation::Verify,
        Continuation::Always,
    ] {
        let report = verify_report(
            &inputs.target,
            &inputs.intermediates,
            &inputs.store,
            &inputs.options,
            continuation,
        );
        let first = report.errors().next().copied();
        if *report.result() != verdict || first != verdict.as_ref().err().copied() {
            return Some(format!(
                "{continuation:?}: verify {:?}, report result {:?}, first event {first:?}",
                verdict.as_ref().err(),
                report.result().as_ref().err(),
            ));
        }
        if verdict.is_ok()
            && report.chain().len() != verdict.as_ref().map_or(0, |path| path.certificates().len())
        {
            return Some(format!(
                "{continuation:?}: chain differs from the verified path"
            ));
        }
    }
    None
}

/// One x509-limbo case's inputs, as `x509_path_limbo.rs` builds them.
fn limbo_cases() -> Vec<(String, Result<Inputs, Skip>)> {
    let certs = kat::load("x509-limbo/certs.kat").unwrap_or_else(|err| panic!("{err}"));
    let ders: Vec<Vec<u8>> = certs
        .iter()
        .map(|record| record.bytes("der").expect("der"))
        .collect();
    let cases = kat::load("x509-limbo/cases.kat").unwrap_or_else(|err| panic!("{err}"));
    let read = |der: &Vec<u8>| Certificate::from_der(der).map_err(|_| Skip::Refused);
    let indices = |text: Option<&str>| -> Vec<usize> {
        text.unwrap_or_default()
            .split(',')
            .filter(|part| !part.is_empty())
            .map(|part| part.parse().expect("index"))
            .collect()
    };
    cases
        .iter()
        .map(|case| {
            let id = case.get("id").unwrap_or("?").to_string();
            let build = || -> Result<Inputs, Skip> {
                let target = read(&ders[indices(case.get("peer"))[0]])?;
                let mut store = TrustStore::new();
                let mut partial = false;
                for index in indices(case.get("trusted")) {
                    let certificate = read(&ders[index])?;
                    partial |= certificate.subject() != certificate.issuer();
                    store.add(certificate);
                }
                let intermediates = indices(case.get("untrusted"))
                    .iter()
                    .map(|&index| read(&ders[index]))
                    .collect::<Result<Vec<_>, _>>()?;
                let time = match case.get("time") {
                    Some("none") | None => 1_780_272_000,
                    Some(text) => text.parse().map_err(|_| Skip::Refused)?,
                };
                let mut options =
                    VerifyOptions::new(date_time_from_unix(time).map_err(|_| Skip::Refused)?);
                options.partial_chain = partial;
                let eku = case.get("eku").and_then(|list| list.split(',').next_back());
                let purpose = match (eku, case.get("kind")) {
                    (Some("serverAuth"), _) | (None, Some("SERVER")) => "sslserver",
                    (Some("clientAuth"), _) | (None, _) => "sslclient",
                    (Some("codeSigning"), _) => "codesign",
                    (Some("emailProtection"), _) => "smimesign",
                    (Some("timeStamping"), _) => "timestampsign",
                    (Some("OCSPSigning"), _) => "ocsphelper",
                    (Some(_), _) => "any",
                };
                options.purpose = Purpose::from_name(purpose);
                let names = match case.get("kind") {
                    Some("SERVER") => case.get("peer_name").unwrap_or_default().to_string(),
                    _ => case.get("peer_names").unwrap_or_default().to_string(),
                };
                for name in names.split(',').filter(|name| !name.is_empty()) {
                    let identity = match name.split_once(':') {
                        Some(("DNS", value)) => ReferenceIdentity::dns(value),
                        Some(("IP", value)) => ReferenceIdentity::ip(value),
                        Some(("RFC822", value)) => ReferenceIdentity::email(value),
                        _ => return Err(Skip::Refused),
                    };
                    options
                        .identities
                        .push(identity.map_err(|_| Skip::Refused)?);
                }
                if let Some(depth) = case.get("max_depth") {
                    options.max_depth = depth.parse().map_err(|_| Skip::Refused)?;
                }
                Ok(Inputs {
                    target,
                    intermediates,
                    store,
                    options,
                })
            };
            (id, build())
        })
        .collect()
}

#[test]
fn verify_is_the_first_event() {
    let mut checked = 0;
    let mut failures = Vec::new();
    for version in ["4.1.1", "3.5.10"] {
        let root = fixture_root(version);
        let runs = fixture_runs();
        let results = parallel(runs.len(), |index| {
            let run = &runs[index];
            let dir = root.join(&run.case);
            let args: Vec<&str> = run.args.split(' ').collect();
            let target = *targets(&args).last().expect("target");
            inputs(&dir, &args, target).ok().map(|inputs| {
                check_first_event(&inputs)
                    .map(|problem| format!("{} {}: {problem}", run.case, run.args))
            })
        });
        for result in results.into_iter().flatten() {
            checked += 1;
            failures.extend(result);
        }
    }
    let cases = limbo_cases();
    let results = parallel(cases.len(), |index| {
        let (id, inputs) = &cases[index];
        inputs
            .as_ref()
            .ok()
            .map(|inputs| check_first_event(inputs).map(|problem| format!("{id}: {problem}")))
    });
    for result in results.into_iter().flatten() {
        checked += 1;
        failures.extend(result);
    }
    eprintln!(
        "verify and the report's first event: {checked} inputs, {} disagree",
        failures.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(checked > 10_000, "{checked}");
}

// ---------------------------------------------------------------------
// s_client's verify callback.

/// One `s_server` and `s_client` pair: the server's certificate files and
/// the client's verification options, in the notes' PKI folder.
struct Pair {
    label: &'static str,
    /// The server's certificate, key, and chain file (none for a lone
    /// certificate).
    cert: &'static str,
    key: &'static str,
    chain: Option<&'static str>,
    /// The client's `-CAfile` (none for an empty store) and other options.
    ca_file: Option<&'static str>,
    client: &'static [&'static str],
}

const PAIRS: &[Pair] = &[
    Pair {
        label: "good",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "leaf expired",
        cert: "leaf-old.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "intermediate expired",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int-old.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "root expired",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root-old.pem"),
        client: &[],
    },
    Pair {
        label: "all expired",
        cert: "leaf-old.pem",
        key: "leaf.key",
        chain: Some("int-old.pem"),
        ca_file: Some("root-old.pem"),
        client: &[],
    },
    Pair {
        label: "leaf not yet valid",
        cert: "leaf-new.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "untrusted",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: None,
        client: &[],
    },
    Pair {
        label: "untrusted and expired",
        cert: "leaf-old.pem",
        key: "leaf.key",
        chain: Some("int-old.pem"),
        ca_file: None,
        client: &[],
    },
    Pair {
        label: "leaf alone",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: None,
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "leaf alone, untrusted",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: None,
        ca_file: None,
        client: &[],
    },
    Pair {
        label: "self-signed",
        cert: "self.pem",
        key: "self.key",
        chain: None,
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "self-signed root sent",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int-root.pem"),
        ca_file: None,
        client: &[],
    },
    Pair {
        label: "intermediate trusted, no root",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("int.pem"),
        client: &[],
    },
    Pair {
        label: "wrong host",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root.pem"),
        client: &["-verify_hostname", "other.example"],
    },
    Pair {
        label: "wrong host, expired",
        cert: "leaf-old.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root.pem"),
        client: &["-verify_hostname", "other.example"],
    },
    Pair {
        label: "wrong host, untrusted",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: None,
        client: &["-verify_hostname", "other.example"],
    },
    Pair {
        label: "right host",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root.pem"),
        client: &["-verify_hostname", "leaf.example"],
    },
    Pair {
        label: "client purpose",
        cert: "leaf-client.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "bad signature",
        cert: "leaf-badsig.pem",
        key: "leaf.key",
        chain: Some("int.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "name constraints",
        cert: "leaf-nc.pem",
        key: "leaf.key",
        chain: Some("int-nc.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "intermediate not a CA",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int-noca.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
    Pair {
        label: "intermediate without keyCertSign",
        cert: "leaf.pem",
        key: "leaf.key",
        chain: Some("int-noku.pem"),
        ca_file: Some("root.pem"),
        client: &[],
    },
];

/// How long `s_server` may take to print its ACCEPT line on a loaded
/// machine.
const SERVER_START: Duration = Duration::from_secs(30);

/// The callback lines `s_client -verify` prints for `pair`, or why the
/// pair did not run. `s_server` binds a port it picks itself, so no other
/// socket can take the port between choosing and binding it, and the port
/// is read from its `ACCEPT 127.0.0.1:PORT` line.
fn s_client_lines(oracle: &Oracle, dir: &Path, pair: &Pair) -> Result<Vec<String>, String> {
    let mut server = Command::new(&oracle.path);
    server
        .args([
            "s_server",
            "-accept",
            "127.0.0.1:0",
            "-naccept",
            "1",
            "-www",
            "-cert",
        ])
        .args([pair.cert, "-key", pair.key])
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(chain) = pair.chain {
        server.args(["-cert_chain", chain]);
    }
    let mut server = server.spawn().map_err(|err| err.to_string())?;
    let (ports, port) = mpsc::channel();
    if let Some(stdout) = server.stdout.take() {
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(address) = line.strip_prefix("ACCEPT ") {
                    let _ = ports.send(
                        address
                            .rsplit(':')
                            .next()
                            .unwrap_or_default()
                            .parse::<u16>(),
                    );
                }
            }
        });
    }
    let stderr = server.stderr.take().map(|mut stderr| {
        thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        })
    });
    let result = if let Ok(Ok(port)) = port.recv_timeout(SERVER_START) {
        let mut client = Command::new(&oracle.path);
        client
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-verify",
                "9",
            ])
            .args(["-attime", NOW, "-no-CApath", "-no-CAstore"])
            .args(pair.client)
            .current_dir(dir)
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(Stdio::null());
        match pair.ca_file {
            Some(file) => client.args(["-CAfile", file]),
            None => client.arg("-no-CAfile"),
        };
        client
            .output_in_time()
            .map_err(|err| err.to_string())
            .map(|output| {
                String::from_utf8_lossy(&[output.stdout, output.stderr].concat())
                    .lines()
                    .filter(|line| {
                        line.starts_with("depth=")
                            || line.starts_with("verify error:")
                            || line.starts_with("verify return:")
                    })
                    .map(str::to_string)
                    .collect()
            })
    } else {
        Err("s_server did not print ACCEPT 127.0.0.1:PORT".into())
    };
    let _ = server.kill();
    let _ = server.wait();
    let stderr = stderr
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    result.map_err(|reason| format!("{reason}; s_server stderr: {}", stderr.trim()))
}

/// The lines `s_client -verify` would print for `report`: for each event,
/// `depth=D SUBJECT`, the error line for a failure, and `verify return:1`.
fn expected_lines(report: &VerifyReport, release: (u32, u32, u32)) -> Vec<String> {
    let mut lines = Vec::new();
    for event in report.events() {
        let depth = match event {
            VerifyEvent::Failed(error) => error.depth(),
            VerifyEvent::Passed(depth) => *depth,
        };
        let subject = report
            .certificate(event)
            .map(|certificate| {
                String::from_utf8_lossy(
                    &certificate
                        .subject()
                        .print(NameFlags::DEFAULT, NameContext::Indented(0)),
                )
                .into_owned()
            })
            .unwrap_or_default();
        lines.push(format!("depth={depth} {subject}"));
        if let VerifyEvent::Failed(error) = event {
            let text = if error.code() == 9 && release.0 < 4 {
                "certificate is not yet valid"
            } else {
                error.text()
            };
            lines.push(format!("verify error:num={}:{text}", error.code()));
        }
        lines.push("verify return:1".into());
    }
    lines
}

#[test]
fn s_client_callbacks_match() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_report: no oracle");
        return;
    }
    let mut unexplained = Vec::new();
    let mut compared = 0;
    for oracle in &oracles {
        let dir = scratch(oracle, "s_client");
        write_notes_pki(oracle, &dir);
        let mut both = fs::read_to_string(dir.join("int.pem")).expect("int");
        both.push_str(&fs::read_to_string(dir.join("root.pem")).expect("root"));
        fs::write(dir.join("int-root.pem"), both).expect("chain");
        for pair in PAIRS {
            let theirs = match s_client_lines(oracle, &dir, pair) {
                Ok(lines) => lines,
                Err(reason) => {
                    unexplained.push(format!("{} {}: {reason}", oracle.version, pair.label));
                    continue;
                }
            };
            let read = |file: &str| read_certificates(&dir.join(file)).unwrap_or_default();
            let target = read(pair.cert).into_iter().next().expect("certificate");
            let intermediates = pair.chain.map(read).unwrap_or_default();
            let mut store = TrustStore::new();
            for certificate in pair.ca_file.map(read).unwrap_or_default() {
                store.add(certificate);
            }
            let mut options = VerifyOptions::new(date_time_from_unix(1_780_272_000).expect("time"));
            options.purpose = Some(Purpose::SslServer);
            options.security_level = Some(2);
            options.max_depth = 9;
            if let Some(host) = pair
                .client
                .iter()
                .skip_while(|arg| **arg != "-verify_hostname")
                .nth(1)
            {
                options
                    .identities
                    .push(ReferenceIdentity::dns(host).expect("host"));
            }
            let report = verify_report(
                &target,
                &intermediates,
                &store,
                &options,
                Continuation::Always,
            );
            let ours = expected_lines(&report, oracle.release);
            compared += 1;
            println!("== {} {}", oracle.version, pair.label);
            for (index, line) in theirs.iter().enumerate() {
                let mark = if ours.get(index) == Some(line) {
                    " "
                } else {
                    "!"
                };
                println!("{mark} {line}");
            }
            if theirs != ours {
                println!("  oxi-ssl:");
                for line in &ours {
                    println!("    {line}");
                }
                unexplained.push(format!("{} {}", oracle.version, pair.label));
            }
        }
    }
    eprintln!("s_client: {compared} pairs, {} differ", unexplained.len());
    assert!(unexplained.is_empty(), "{unexplained:#?}");
}

// ---------------------------------------------------------------------
// The hostile chains.

#[test]
#[ignore = "a timing: run with --ignored --nocapture, pinned to one core"]
fn hostile_chains_stay_in_budget() {
    let root = fixture_root("4.1.1");
    let median = |mut samples: Vec<Duration>| {
        samples.sort_unstable();
        samples[samples.len() / 2]
    };
    let mut slowest = Duration::ZERO;
    for run in fixture_runs()
        .iter()
        .filter(|run| run.case.starts_with("hostile/"))
    {
        let dir = root.join(&run.case);
        let args: Vec<&str> = run.args.split(' ').collect();
        let target = *targets(&args).last().expect("target");
        let Ok(inputs) = inputs(&dir, &args, target) else {
            continue;
        };
        let time = |work: &dyn Fn()| {
            median(
                (0..5)
                    .map(|_| {
                        let start = Instant::now();
                        work();
                        start.elapsed()
                    })
                    .collect(),
            )
        };
        let verified = time(&|| {
            let _ = verify(
                &inputs.target,
                &inputs.intermediates,
                &inputs.store,
                &inputs.options,
            );
        });
        let mut cells = vec![format!("verify {verified:?}")];
        for continuation in [
            Continuation::Stop,
            Continuation::Verify,
            Continuation::Always,
        ] {
            let report = verify_report(
                &inputs.target,
                &inputs.intermediates,
                &inputs.store,
                &inputs.options,
                continuation,
            );
            let elapsed = time(&|| {
                let _ = verify_report(
                    &inputs.target,
                    &inputs.intermediates,
                    &inputs.store,
                    &inputs.options,
                    continuation,
                );
            });
            slowest = slowest.max(elapsed);
            cells.push(format!(
                "{continuation:?} {elapsed:?} {}",
                show(&Some(report_errors(&report)))
            ));
        }
        println!("{}\t{}", run.case, cells.join("\t"));
    }
    assert!(slowest < Duration::from_secs(2), "{slowest:?}");
}
