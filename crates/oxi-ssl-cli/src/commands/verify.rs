//! `verify`: check certificate chains (openssl-verify(1)).
//!
//! The options are read in order, and some act where they stand, as the
//! oracle's do: `-untrusted`, `-trusted` and `-CRLfile` load their files,
//! `-CApath` must name a folder, and `-purpose`, `-policy`, `-verify_name`,
//! `-nameopt` and the identities are checked. Then `-trusted` is refused
//! beside `-CAfile`, `-CApath` or `-CAstore`, and the trust store is
//! loaded: the `-CRLfile` CRLs first, so they rank ahead of the others as
//! OpenSSL ranks them, then `-trusted` alone, or `-CAfile`, `-CApath` and
//! `-CAstore`, the first two falling back to their defaults unless
//! `-no-CAfile` or `-no-CApath` says not to. Each certificate file, or stdin when none is
//! given, is then verified by `verify_report` under
//! [`Continuation::Verify`], which goes on past the errors `openssl
//! verify` goes on past, and its errors are printed in the order the
//! report gives them. The exit status is 2 when any file fails.
//!
//! Not here: `-crl_download`, which needs an HTTP client; `-x509_strict`,
//! `-allow_proxy_certs`, the Suite B modes and `-vfyopt`, which the library
//! has no setting for; `-policy` by object name; and the provider options
//! (docs/research/cli-verify.md).

use std::borrow::Cow;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use oxi_ssl::asn1::{DateTime, Integer, ObjectIdentifier, Reader, Tag};
use oxi_ssl::x509::name::{NameFlags, NameOptions, object_name};
use oxi_ssl::x509::{
    CRL_PEM_LABEL, Certificate, Continuation, CrlCheck, NameContext, Origin, PolicyQualifier,
    PolicySets, Purpose, ReferenceIdentity, TrustStore, ValidPolicy, VerifyErrorKind, VerifyEvent,
    VerifyOptions, VerifyReport, date_time_from_unix, verify_report,
};

use super::{strerror, usage_error};
use crate::Io;
use crate::opts::{self, Entry, ParseError, Spec, Token, Value};

const SPEC: Spec = Spec {
    command: "verify",
    usage: "[options] [cert...]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag(
            "verbose",
            "Print extra information about the operations being performed.",
        ),
        Entry::opt(
            "nameopt",
            Value::Str,
            "Certificate subject/issuer name printing options",
        ),
        Entry::Section("Certificate chain options"),
        Entry::opt("trusted", Value::InFile, "A file of trusted certificates"),
        Entry::opt(
            "CAfile",
            Value::InFile,
            "File in PEM format with trusted CA certs",
        ),
        Entry::opt(
            "CApath",
            Value::Dir,
            "Dir with trusted CA cert files in PEM format",
        ),
        Entry::opt("CAstore", Value::Uri, "URI of store with trusted CA certs"),
        Entry::flag(
            "no-CAfile",
            "Do not load the default trusted certificates file",
        ),
        Entry::flag(
            "no-CApath",
            "Do not load trusted certificates from the default directory",
        ),
        Entry::flag(
            "no-CAstore",
            "Do not load trusted certificates from the default certificates store",
        ),
        Entry::opt(
            "untrusted",
            Value::InFile,
            "A file of untrusted certificates",
        ),
        Entry::opt(
            "CRLfile",
            Value::InFile,
            "File containing one or more CRL's (in PEM format) to load",
        ),
        Entry::flag(
            "show_chain",
            "Display information about the certificate chain",
        ),
        Entry::Section("Validation options"),
        Entry::opt(
            "policy",
            Value::Str,
            "adds policy to the acceptable policy set",
        ),
        Entry::opt("purpose", Value::Str, "certificate chain purpose"),
        Entry::opt("verify_name", Value::Str, "verification policy name"),
        Entry::opt("verify_depth", Value::NonNegative, "chain depth limit"),
        Entry::opt(
            "auth_level",
            Value::NonNegative,
            "chain authentication security level",
        ),
        Entry::opt("attime", Value::IntMax, "verification epoch time"),
        Entry::opt("verify_hostname", Value::Str, "expected peer hostname"),
        Entry::opt("verify_email", Value::Str, "expected peer email"),
        Entry::opt("verify_ip", Value::Str, "expected peer IP address"),
        Entry::flag("ignore_critical", "permit unhandled critical extensions"),
        Entry::flag("issuer_checks", "(deprecated)"),
        Entry::flag("crl_check", "check leaf certificate revocation"),
        Entry::flag("crl_check_all", "check full chain revocation"),
        Entry::flag("policy_check", "perform rfc5280 policy checks"),
        Entry::flag(
            "explicit_policy",
            "set policy variable require-explicit-policy",
        ),
        Entry::flag("inhibit_any", "set policy variable inhibit-any-policy"),
        Entry::flag("inhibit_map", "set policy variable inhibit-policy-mapping"),
        Entry::flag("extended_crl", "enable extended CRL features"),
        Entry::flag("use_deltas", "use delta CRLs"),
        Entry::flag("policy_print", "print policy processing diagnostics"),
        Entry::flag("check_ss_sig", "check root CA self-signatures"),
        Entry::flag("trusted_first", "search trust store first (default)"),
        Entry::flag(
            "partial_chain",
            "accept chains anchored by intermediate trust-store CAs",
        ),
        Entry::flag("no_alt_chains", "(deprecated)"),
        Entry::flag("no_check_time", "ignore certificate validity time"),
        Entry::Param(
            "cert",
            "Certificate(s) to verify (optional; stdin used otherwise)",
        ),
    ],
};

/// The trust store a command line asks for.
#[derive(Default)]
struct Trust<'a> {
    /// The last `-CAfile`, `-CApath` and `-CAstore`: each replaces the one
    /// before.
    ca_file: Option<&'a [u8]>,
    ca_path: Option<&'a [u8]>,
    ca_store: Option<&'a [u8]>,
    no_ca_file: bool,
    no_ca_path: bool,
    /// The contents of every `-trusted`, read and checked as each was
    /// given; when any was given, they are the whole store.
    trusted: Option<Vec<Vec<u8>>>,
    /// The contents of every `-CRLfile`, read and checked as each was
    /// given.
    crls: Vec<Vec<u8>>,
}

/// The reference identities: the last of each kind given counts, as each
/// option replaces the one before.
#[derive(Default)]
struct Identities {
    host: Option<ReferenceIdentity>,
    email: Option<ReferenceIdentity>,
    ip: Option<ReferenceIdentity>,
}

/// A `verify` command line, read before any certificate is checked.
struct Request<'a> {
    trust: Trust<'a>,
    untrusted: Vec<Certificate>,
    options: VerifyOptions,
    identities: Identities,
    /// A policy option was given, so OpenSSL processes policies and
    /// `-policy_print` has sets to print.
    policy_option: bool,
    policy_print: bool,
    show_chain: bool,
    names: NameOptions,
    targets: Vec<&'a [u8]>,
}

/// Why the command stopped before checking a certificate, with what it
/// printed already.
struct Stop(u8);

/// Runs `verify`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let request = match parse(args, io) {
        Ok(request) => request,
        Err(Stop(code)) => return code,
    };
    let store = match load_store(&request.trust, io) {
        Ok(store) => store,
        Err(Stop(code)) => return code,
    };
    let mut options = request.options.clone();
    let identities = &request.identities;
    options.identities.extend(
        [&identities.host, &identities.email, &identities.ip]
            .into_iter()
            .flatten()
            .cloned(),
    );
    let mut failed = false;
    if request.targets.is_empty() {
        failed |= !check(None, &request, &store, &options, io);
    }
    for target in &request.targets {
        failed |= !check(Some(target), &request, &store, &options, io);
    }
    if failed { 2 } else { 0 }
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<Request<'a>, Stop> {
    let mut request = Request {
        trust: Trust::default(),
        untrusted: Vec::new(),
        options: VerifyOptions::new(time_at(now())?),
        identities: Identities::default(),
        policy_option: false,
        policy_print: false,
        show_chain: false,
        names: NameOptions::new(),
        targets: Vec::new(),
    };
    let usage = |error: &ParseError, io: &mut Io<'_>| Stop(usage_error("verify", &SPEC, error, io));
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value.unwrap_or_default()),
            Ok(Token::Unlisted(name)) => {
                return Err(usage(&ParseError::Unknown(name.to_vec()), io));
            }
            Err(error) => return Err(usage(&error, io)),
        };
        option(&mut request, name, value, io)?;
    }
    request.targets = parser.params();
    let trust = &request.trust;
    if trust.trusted.is_some()
        && (trust.ca_file.is_some() || trust.ca_path.is_some() || trust.ca_store.is_some())
    {
        say!(
            io.stderr,
            "verify: Cannot use -trusted with -CAfile, -CApath or -CAstore"
        );
        return Err(Stop(1));
    }
    Ok(request)
}

/// Acts on one option where it stands on the command line.
fn option<'a>(
    request: &mut Request<'a>,
    name: &str,
    value: &'a [u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let text = std::str::from_utf8(value).ok();
    let options = &mut request.options;
    match name {
        "nameopt" => {
            // The oracle prints only its error stack for a bad value.
            text.and_then(|text| request.names.push(text).ok())
                .ok_or(Stop(1))?;
        }
        "trusted" => {
            let contents = load_trusted(value, io)?;
            request.trust.trusted.get_or_insert_default().push(contents);
        }
        "CRLfile" => request.trust.crls.push(load_crls(value, io)?),
        "CAfile" => request.trust.ca_file = Some(value),
        "CApath" => request.trust.ca_path = Some(value),
        "CAstore" => request.trust.ca_store = Some(value),
        "no-CAfile" => request.trust.no_ca_file = true,
        "no-CApath" => request.trust.no_ca_path = true,
        "untrusted" => {
            let certificates = load_certificates(value, "untrusted certificates", io)?;
            request.untrusted.extend(certificates);
        }
        "show_chain" => request.show_chain = true,
        "policy" => {
            let Some(oid) = text.and_then(|text| text.parse::<ObjectIdentifier>().ok()) else {
                say!(io.stderr, "verify: Invalid Policy ", value);
                return Err(Stop(1));
            };
            options.initial_policies.push(oid);
            request.policy_option = true;
        }
        "purpose" => {
            let Some(purpose) = text.and_then(Purpose::from_name) else {
                say!(io.stderr, "verify: Invalid purpose ", value);
                return Err(Stop(1));
            };
            options.purpose = Some(purpose);
        }
        "verify_name" => {
            let Some(named) = text.and_then(named_purpose) else {
                say!(io.stderr, "verify: Invalid verify name ", value);
                return Err(Stop(1));
            };
            if let Some(purpose) = named {
                options.purpose = Some(purpose);
            }
        }
        "verify_depth" => options.max_depth = usize::try_from(number(value)).unwrap_or(0),
        "auth_level" => {
            options.security_level = Some(u8::try_from(number(value)).unwrap_or(u8::MAX));
        }
        "attime" => options.time = time_at(number(value))?,
        // The oracle refuses an identity it cannot use with no message.
        "verify_hostname" => {
            request.identities.host = match text {
                Some("") => None,
                text => Some(identity(text, ReferenceIdentity::dns)?),
            };
        }
        "verify_email" => {
            request.identities.email = Some(identity(text, ReferenceIdentity::email)?);
        }
        "verify_ip" => request.identities.ip = Some(identity(text, ReferenceIdentity::ip)?),
        "ignore_critical" => options.ignore_critical = true,
        "crl_check" if options.crl_check != CrlCheck::All => options.crl_check = CrlCheck::Target,
        "crl_check_all" => options.crl_check = CrlCheck::All,
        "use_deltas" => options.use_deltas = true,
        "extended_crl" => options.extended_crl = true,
        "no_check_time" => options.no_check_time = true,
        "policy_check" => request.policy_option = true,
        "explicit_policy" => {
            options.explicit_policy = true;
            request.policy_option = true;
        }
        "inhibit_any" => {
            options.inhibit_any_policy = true;
            request.policy_option = true;
        }
        "inhibit_map" => {
            options.inhibit_policy_mapping = true;
            request.policy_option = true;
        }
        "policy_print" => request.policy_print = true,
        "check_ss_sig" => options.check_self_signature = true,
        "partial_chain" => options.partial_chain = true,
        // `-verbose` prints nothing more here; trusted-first is how paths
        // are always built; the deprecated flags do nothing; and with no
        // default store, `-no-CAstore` has nothing to turn off.
        _ => {}
    }
    Ok(())
}

/// An integer option's value, which the option table has checked.
fn number(value: &[u8]) -> i64 {
    opts::integer(value).unwrap_or(0)
}

fn identity(
    text: Option<&str>,
    parse: impl Fn(&str) -> Result<ReferenceIdentity, oxi_ssl::x509::Error>,
) -> Result<ReferenceIdentity, Stop> {
    text.and_then(|text| parse(text).ok()).ok_or(Stop(1))
}

/// The purpose a `-verify_name` sets, `None` for `default`, which leaves it
/// as it was; an unknown name gives no answer.
fn named_purpose(name: &str) -> Option<Option<Purpose>> {
    Some(match name {
        "default" => None,
        "pkcs7" | "smime_sign" => Some(Purpose::SmimeSign),
        "smime_encrypt" => Some(Purpose::SmimeEncrypt),
        "ssl_client" => Some(Purpose::SslClient),
        "ssl_server" => Some(Purpose::SslServer),
        "code_sign" => Some(Purpose::CodeSign),
        _ => return None,
    })
}

/// The seconds since 1970 now, as the clock says.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// The validation time `seconds` after 1970, held to the years 0 to 9999
/// a certificate's dates can name.
fn time_at(seconds: i64) -> Result<DateTime, Stop> {
    const FIRST: i64 = -62_167_219_200;
    const LAST: i64 = 253_402_300_799;
    date_time_from_unix(seconds.clamp(FIRST, LAST)).map_err(|_| Stop(1))
}

/// A file name given to an option that reads it as a store URI: a `file:`
/// URI names the path after it, `file://localhost/P` and `file:///P` the
/// absolute path `/P`.
fn store_path(name: &[u8]) -> Cow<'_, Path> {
    let path = match name.get(..5) {
        Some(scheme) if scheme.eq_ignore_ascii_case(b"file:") => {
            let rest = &name[5..];
            if let Some(local) = rest.strip_prefix(b"//localhost/") {
                &rest[rest.len() - local.len() - 1..]
            } else if rest.starts_with(b"///") {
                &rest[2..]
            } else {
                rest
            }
        }
        _ => name,
    };
    opts::path(path)
}

/// The bytes of `path`, or the oracle's message for a file that does not
/// open, naming `what` it holds: a reason after the name, except for a
/// file it may not read. A folder reads as empty, holding nothing.
fn read_file(path: &Path, name: &[u8], what: &str, io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
    if path.is_dir() {
        return Ok(Vec::new());
    }
    std::fs::read(path).map_err(|error| {
        let reason = if error.kind() == ErrorKind::PermissionDenied {
            String::new()
        } else {
            format!(": {}", strerror(&error))
        };
        say!(
            io.stderr,
            "Could not open file or uri for loading ",
            what,
            " from ",
            name,
            reason
        );
        Stop(1)
    })
}

/// Every certificate in PEM text, or the one certificate DER bytes hold;
/// nothing when they hold none.
fn certificates(bytes: &[u8]) -> Vec<Certificate> {
    if is_pem(bytes) {
        Certificate::from_pem_all(bytes).unwrap_or_default()
    } else {
        Certificate::from_der(bytes)
            .map(|c| vec![c])
            .unwrap_or_default()
    }
}

fn is_pem(bytes: &[u8]) -> bool {
    bytes.windows(11).any(|window| window == b"-----BEGIN ")
}

/// Loads `-untrusted`'s certificates.
fn load_certificates(name: &[u8], what: &str, io: &mut Io<'_>) -> Result<Vec<Certificate>, Stop> {
    let bytes = read_file(&store_path(name), name, what, io)?;
    let found = certificates(&bytes);
    if found.is_empty() {
        say!(io.stderr, "Could not find or decode ", what, " from ", name);
        return Err(Stop(1));
    }
    Ok(found)
}

/// Reads a `-trusted` file, which must hold a certificate. Its CRLs are
/// dropped: `-trusted` reads certificates only.
fn load_trusted(name: &[u8], io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
    load_into_store(name, "trusted certificates", io, |store, bytes| {
        store.add_ca_file_contents(&without_crls(bytes))
    })
    .map(|bytes| without_crls(&bytes).into_owned())
}

/// PEM text without its CRL blocks, or the bytes as they are when they
/// are not PEM or do not decode.
fn without_crls(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !is_pem(bytes) {
        return Cow::Borrowed(bytes);
    }
    match oxi_ssl::pem::decode_all(bytes) {
        Ok(blocks) => Cow::Owned(
            blocks
                .iter()
                .filter(|block| block.label() != CRL_PEM_LABEL)
                .flat_map(|block| {
                    oxi_ssl::pem::encode(block.label(), block.contents())
                        .as_bytes()
                        .to_vec()
                })
                .collect(),
        ),
        Err(_) => Cow::Borrowed(bytes),
    }
}

/// Reads a `-CRLfile`, which must hold a CRL.
fn load_crls(name: &[u8], io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
    load_into_store(name, "other CRLs", io, |store, bytes| {
        store.add_crl_file_contents(bytes)
    })
}

/// Reads a file the store will take, checking it holds something by
/// adding it to a store of its own, since a store that holds a
/// certificate or CRL already adds nothing for it.
fn load_into_store(
    name: &[u8],
    what: &str,
    io: &mut Io<'_>,
    add: impl Fn(&mut TrustStore, &[u8]) -> Result<usize, oxi_ssl::x509::Error>,
) -> Result<Vec<u8>, Stop> {
    let bytes = read_file(&store_path(name), name, what, io)?;
    if add(&mut TrustStore::new(), &bytes).unwrap_or(0) == 0 {
        say!(io.stderr, "Could not find or decode ", what, " from ", name);
        return Err(Stop(1));
    }
    Ok(bytes)
}

/// The file `openssl verify` reads with no `-CAfile`: `SSL_CERT_FILE`, or
/// the system bundle.
fn default_file() -> Option<PathBuf> {
    const BUNDLES: [&str; 4] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    match std::env::var_os("SSL_CERT_FILE") {
        Some(file) => Some(file.into()),
        None if cfg!(unix) => BUNDLES
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file()),
        None => None,
    }
}

/// The folders `openssl verify` looks in with no `-CApath`:
/// `SSL_CERT_DIR`, a list, or the system's.
fn default_dirs() -> Vec<PathBuf> {
    match std::env::var_os("SSL_CERT_DIR") {
        Some(list) => std::env::split_paths(&list).collect(),
        None if cfg!(unix) => vec![PathBuf::from("/etc/ssl/certs")],
        None => Vec::new(),
    }
}

/// The trust store: the `-CRLfile` CRLs, then `-trusted`'s certificates
/// alone, or `-CAfile`, `-CApath` and `-CAstore`, the first two in their
/// default forms unless told not to. A default that does not load adds
/// nothing.
fn load_store(trust: &Trust<'_>, io: &mut Io<'_>) -> Result<TrustStore, Stop> {
    let mut store = TrustStore::new();
    for crls in &trust.crls {
        let _ = store.add_crl_file_contents(crls);
    }
    if let Some(trusted) = &trust.trusted {
        for contents in trusted {
            let _ = store.add_ca_file_contents(contents);
        }
        return Ok(store);
    }
    match trust.ca_file {
        Some(name) => {
            // The file loads when it holds a certificate or a CRL, which a
            // store of its own counts.
            let bytes = std::fs::read(opts::path(name)).unwrap_or_default();
            let mut probe = TrustStore::new();
            let certificates = probe.add_ca_file_contents(&bytes).unwrap_or(0);
            if certificates + probe.crls().count() == 0 {
                say!(io.stderr, "Error loading file ", name);
                return Err(Stop(1));
            }
            let _ = store.add_ca_file_contents(&bytes);
        }
        None if !trust.no_ca_file => {
            if let Some(bytes) = default_file().and_then(|path| std::fs::read(path).ok()) {
                let _ = store.add_ca_file_contents(&bytes);
            }
        }
        None => {}
    }
    match trust.ca_path {
        Some(name) => {
            let _ = store.add_ca_path(opts::path(name));
        }
        None if !trust.no_ca_path => {
            for dir in default_dirs() {
                let _ = store.add_ca_path(dir);
            }
        }
        None => {}
    }
    if let Some(name) = trust.ca_store {
        let path = store_path(name);
        if path.is_dir() {
            let _ = store.add_ca_path(&path);
        } else {
            let Ok(bytes) = std::fs::read(&path) else {
                say!(io.stderr, "Error loading store URI ", name);
                return Err(Stop(1));
            };
            let _ = store.add_ca_file_contents(&bytes);
        }
    }
    Ok(store)
}

/// Verifies one certificate file, or stdin, and prints the verdict.
/// Returns whether it verified.
fn check(
    target: Option<&[u8]>,
    request: &Request<'_>,
    store: &TrustStore,
    options: &VerifyOptions,
    io: &mut Io<'_>,
) -> bool {
    let Some(certificate) = load_target(target, io) else {
        return false;
    };
    let name = target.unwrap_or(b"stdin");
    let report = verify_report(
        &certificate,
        &request.untrusted,
        store,
        options,
        Continuation::Verify,
    );
    let flags = request.names.flags();
    for event in report.events() {
        let VerifyEvent::Failed(error) = event else {
            continue;
        };
        if error.kind() == VerifyErrorKind::NoExplicitPolicy {
            say!(io.stderr, error.to_string());
            print_policies(&report.policies().cloned().unwrap_or_default(), io);
        } else {
            if let Some(certificate) = report.certificate(event) {
                say!(io.stderr, subject(certificate, flags));
            }
            say!(io.stderr, error.to_string());
        }
    }
    let verified = report.result().is_ok();
    if !verified {
        say!(io.stderr, "error ", name, ": verification failed");
        return false;
    }
    // `-policy_print` prints the sets of a chain that verified with no
    // error at all, and only when a policy option turned policies on.
    if request.policy_print
        && request.policy_option
        && let Some(sets) = report.policies()
    {
        print_policies(sets, io);
    }
    say!(io.stdout, name, ": OK");
    if request.show_chain {
        print_chain(&report, flags, io);
    }
    true
}

/// The certificate in a target file, or stdin: the first in PEM text, or
/// DER bytes; or the oracle's message for a file that does not open or
/// holds none.
fn load_target(target: Option<&[u8]>, io: &mut Io<'_>) -> Option<Certificate> {
    const WHAT: &str = "certificate file";
    let bytes = match target {
        Some(name) => read_file(&store_path(name), name, WHAT, io).ok()?,
        None => {
            let mut bytes = Vec::new();
            let _ = io.stdin.read_to_end(&mut bytes);
            bytes
        }
    };
    let certificate = if is_pem(&bytes) {
        Certificate::from_pem(&bytes)
    } else {
        Certificate::from_der(&bytes)
    };
    let found = certificate.ok();
    if found.is_none() {
        let name = target.unwrap_or(b"<stdin>");
        say!(io.stderr, "Could not find or decode ", WHAT, " from ", name);
    }
    found
}

fn subject(certificate: &Certificate, flags: NameFlags) -> Vec<u8> {
    certificate.subject().print(flags, NameContext::Indented(0))
}

/// `-show_chain`: each certificate of the chain that verified, those the
/// trust store did not supply marked.
fn print_chain(report: &VerifyReport, flags: NameFlags, io: &mut Io<'_>) {
    say!(io.stdout, "Chain:");
    for (depth, entry) in report.chain().iter().enumerate() {
        let mark = if entry.origin() == Origin::TrustStore {
            ""
        } else {
            " (untrusted)"
        };
        say!(
            io.stdout,
            format!("depth={depth}: "),
            subject(entry.certificate(), flags),
            mark
        );
    }
}

/// The policy sets, as `-policy_print` and error 43 print them.
fn print_policies(sets: &PolicySets, io: &mut Io<'_>) {
    let explicit = if sets.require_explicit() {
        "True"
    } else {
        "False"
    };
    say!(io.stderr, "Require explicit Policy: ", explicit);
    for (title, policies) in [("Authority", sets.authority()), ("User", sets.user())] {
        if policies.is_empty() {
            say!(io.stderr, title, " Policies: <empty>");
            continue;
        }
        say!(io.stderr, title, " Policies:");
        for policy in policies {
            print_policy(policy, io);
        }
    }
}

fn print_policy(policy: &ValidPolicy, io: &mut Io<'_>) {
    say!(io.stderr, "  Policy: ", oid_text(policy.policy()));
    let critical = if policy.critical() {
        "Critical"
    } else {
        "Non Critical"
    };
    say!(io.stderr, "    ", critical);
    if policy.qualifiers().is_empty() {
        say!(io.stderr, "    No Qualifiers");
    }
    for qualifier in policy.qualifiers() {
        if qualifier.id == PolicyQualifier::CPS {
            say!(
                io.stderr,
                "    CPS: ",
                c_string(qualifier.qualifier.contents())
            );
        } else if qualifier.id == PolicyQualifier::USER_NOTICE {
            say!(io.stderr, "    User Notice:");
            print_notice(qualifier.qualifier.contents(), io);
        } else {
            say!(
                io.stderr,
                "      Unknown Qualifier: ",
                oid_text(&qualifier.id)
            );
        }
    }
}

/// An object identifier by its long name when OpenSSL knows one.
fn oid_text(oid: &ObjectIdentifier) -> String {
    object_name(oid).map_or_else(|| oid.to_string(), |(_, long)| long.to_string())
}

/// The lines of a UserNotice (RFC 5280 section 4.2.1.4): its
/// NoticeReference's organization and numbers, then its explicitText. A
/// part that does not decode is left out.
fn print_notice(contents: &[u8], io: &mut Io<'_>) {
    let mut notice = Reader::new(contents);
    if let Ok(Some(mut reference)) = notice.read_optional_constructed(Tag::SEQUENCE) {
        if let Ok(organization) = reference.read_element() {
            say!(
                io.stderr,
                "      Organization: ",
                c_string(organization.contents())
            );
        }
        if let Ok(mut list) = reference.read_sequence() {
            let mut numbers = Vec::new();
            while let Ok(number) = list.read::<Integer<'_>>() {
                numbers.push(integer_text(&number));
            }
            let label = if numbers.len() == 1 {
                "Number"
            } else {
                "Numbers"
            };
            say!(io.stderr, "      ", label, ": ", numbers.join(", "));
        }
    }
    if let Ok(text) = notice.read_element() {
        say!(
            io.stderr,
            "      Explicit Text: ",
            c_string(text.contents())
        );
    }
}

/// A string's octets as C's `printf("%s")` prints them: up to the first
/// NUL, so a BMPString's text, whose first octet is usually zero, prints
/// as nothing, as in both oracles.
fn c_string(contents: &[u8]) -> &[u8] {
    let end = contents
        .iter()
        .position(|&octet| octet == 0)
        .unwrap_or(contents.len());
    &contents[..end]
}

/// An INTEGER in decimal.
fn integer_text(number: &Integer<'_>) -> String {
    let bytes = number.as_bytes();
    let negative = number.is_negative();
    let magnitude = bytes.iter().fold(0u128, |value, &octet| {
        let octet = if negative { !octet } else { octet };
        value.wrapping_shl(8) | u128::from(octet)
    });
    if negative {
        format!("-{}", magnitude.wrapping_add(1))
    } else {
        magnitude.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::{named_purpose, store_path, time_at};
    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::x509::Purpose;
    use std::path::Path;

    #[test]
    fn file_uris_name_their_paths() {
        assert_eq!(store_path(b"leaf.pem"), Path::new("leaf.pem"));
        assert_eq!(store_path(b"file:leaf.pem"), Path::new("leaf.pem"));
        assert_eq!(store_path(b"FILE:leaf.pem"), Path::new("leaf.pem"));
        assert_eq!(store_path(b"file:///tmp/x.pem"), Path::new("/tmp/x.pem"));
        assert_eq!(
            store_path(b"file://localhost/tmp/x.pem"),
            Path::new("/tmp/x.pem")
        );
    }

    #[test]
    fn times_past_the_years_a_certificate_names_are_held_to_them() {
        assert_eq!(
            time_at(i64::MAX).ok(),
            DateTime::new(9999, 12, 31, 23, 59, 59).ok()
        );
        assert_eq!(time_at(i64::MIN).ok(), DateTime::new(0, 1, 1, 0, 0, 0).ok());
    }

    #[test]
    fn verify_names_set_their_purposes() {
        assert_eq!(named_purpose("ssl_server"), Some(Some(Purpose::SslServer)));
        assert_eq!(named_purpose("default"), Some(None));
        assert_eq!(named_purpose("bogus"), None);
    }
}
