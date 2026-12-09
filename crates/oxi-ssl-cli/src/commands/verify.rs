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
//! given, is then verified by `verify_report_with_lookups` under
//! [`Continuation::Verify`], which goes on past the errors `openssl
//! verify` goes on past, and its errors are printed in the order the
//! report gives them. All of them are verified against one store, which
//! reads the folders' files as they are needed, with one record of the
//! files opened, so a file one verification opened counts for the next,
//! as both oracles keep one store for the command. The exit status is 2
//! when any file fails.
//!
//! With `-crl_download`, a certificate whose issuer's CRLs the store does
//! not hold gets them over HTTP from its CRL distribution points
//! ([`Download`]). The provider options are read as ADR 0012 places them
//! ([`Providers::take`]): `-provider base` and `-propquery` change
//! nothing here. Not here: `-allow_proxy_certs` and the Suite B modes,
//! which ADR 0012 places out (docs/research/cli-verify.md).

use std::cell::{Cell, RefCell};
use std::time::Instant;

use oxi_ssl::asn1::{Integer, ObjectIdentifier, Reader, Tag};
use oxi_ssl::x509::name::{NameFlags, NameOptions, object_name};
use oxi_ssl::x509::{
    Certificate, CertificateRevocationList, Continuation, CrlDistributionPoints,
    DistributionPointName, GeneralName, Lookups, Name, NameContext, NoRevocation, PolicyQualifier,
    PolicySets, Revocation, ValidPolicy, VerifyError, VerifyErrorKind, VerifyEvent, VerifyOptions,
    VerifyReport, verify_report_with_lookups,
};

use super::params::{self, Providers};
use super::usage_error;
use crate::Io;
use crate::http::{self, Url};
use crate::keys::file::read_capped;
use crate::opts::{Entry, ParseError, Spec, Token, Value};
use crate::verification::{
    self, Lazy, Stop, StoreError, Trust, VALIDATION, Validation, is_pem, join, load_certificates,
    load_crls, load_trusted, read_file, store_path,
};

const SPEC: Spec = Spec {
    command: "verify",
    usage: "[options] [cert...]",
    entries: &ENTRIES,
};

const HEAD: [Entry; 17] = [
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
        "crl_download",
        "Try downloading CRL information for certificates via their CDP entries",
    ),
    Entry::flag(
        "show_chain",
        "Display information about the certificate chain",
    ),
    Entry::Section("Validation options"),
];

/// The option 4.1.1 lists last of the validation options in `verify`
/// alone.
const VFYOPT: [Entry; 1] = [Entry::opt(
    "vfyopt",
    Value::Str,
    "Verification parameter in n:v form",
)];

/// The provider options, which ADR 0012 places ([`Providers::take`]).
const PROVIDERS: [Entry; 5] = [
    Entry::Section("Provider options"),
    params::PROVIDER_PATH,
    params::PROVIDER,
    params::PROVPARAM,
    params::PROPQUERY,
];

const PARAMS: [Entry; 1] = [Entry::Param(
    "cert",
    "Certificate(s) to verify (optional; stdin used otherwise)",
)];

const ENTRIES: [Entry; 50] = join(&[&HEAD, &VALIDATION, &VFYOPT, &PROVIDERS, &PARAMS]);

/// A `verify` command line, read before any certificate is checked.
struct Request<'a> {
    trust: Trust<'a>,
    untrusted: Vec<Certificate>,
    validation: Validation,
    show_chain: bool,
    crl_download: bool,
    names: NameOptions,
    /// The first `-vfyopt`. oxi-ssl's verifiers take no signature
    /// parameters, so each target that loads fails with it, as 4.1.1
    /// fails one with any name but the SM2 identifiers.
    vfyopt: Option<&'a [u8]>,
    targets: Vec<&'a [u8]>,
}

/// Runs `verify`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let request = match parse(args, io) {
        Ok(request) => request,
        Err(Stop(code)) => return code,
    };
    let sources = match request.trust.open() {
        Ok(sources) => sources,
        Err(error) => {
            match error {
                StoreError::CaFile(name) => say!(io.stderr, "Error loading file ", name),
                StoreError::CaStore(name) => say!(io.stderr, "Error loading store URI ", name),
            }
            return 1;
        }
    };
    let options = request.validation.options_at(verification::now());
    let mut store = sources.lazy(options.max_depth, options.extended_crl);
    let mut lookups = Lookups::new();
    let mut failed = false;
    if request.targets.is_empty() {
        failed |= !check(None, &request, &mut store, &mut lookups, &options, io);
    }
    for target in &request.targets {
        failed |= !check(
            Some(target),
            &request,
            &mut store,
            &mut lookups,
            &options,
            io,
        );
    }
    if failed { 2 } else { 0 }
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<Request<'a>, Stop> {
    let mut request = Request {
        trust: Trust::default(),
        untrusted: Vec::new(),
        validation: Validation::new()?,
        show_chain: false,
        crl_download: false,
        names: NameOptions::new(),
        vfyopt: None,
        targets: Vec::new(),
    };
    let usage = |error: &ParseError, io: &mut Io<'_>| Stop(usage_error("verify", &SPEC, error, io));
    let mut providers = Providers::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value.unwrap_or_default()),
            Ok(Token::Unlisted(name)) => {
                return Err(usage(&ParseError::Unknown(name.to_vec()), io));
            }
            Err(error) => return Err(usage(&error, io)),
        };
        if !providers.take("verify", name, value, io).map_err(Stop)? {
            option(&mut request, name, value, io)?;
        }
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
    if request.validation.option("verify", name, value, io)? || request.trust.option(name, value) {
        return Ok(());
    }
    match name {
        "nameopt" => {
            // The oracle prints only its error stack for a bad value.
            std::str::from_utf8(value)
                .ok()
                .and_then(|text| request.names.push(text).ok())
                .ok_or(Stop(1))?;
        }
        "trusted" => {
            let contents = load_trusted(value, io)?;
            request.trust.trusted.get_or_insert_default().push(contents);
        }
        "CRLfile" => request.trust.crls.push(load_crls(value, "other CRLs", io)?),
        "untrusted" => {
            let certificates = load_certificates(value, "untrusted certificates", io)?;
            request.untrusted.extend(certificates);
        }
        "show_chain" => request.show_chain = true,
        "crl_download" => request.crl_download = true,
        "vfyopt" => {
            request.vfyopt.get_or_insert(value);
        }
        // `-verbose` prints nothing more here.
        _ => {}
    }
    Ok(())
}

/// Verifies one certificate file, or stdin, against `store` after the
/// verifications `lookups` records, and prints the verdict. Returns
/// whether it verified.
fn check(
    target: Option<&[u8]>,
    request: &Request<'_>,
    store: &mut Lazy<'_>,
    lookups: &mut Lookups,
    options: &VerifyOptions,
    io: &mut Io<'_>,
) -> bool {
    let Some(certificate) = load_target(target, io) else {
        return false;
    };
    if let Some(vfyopt) = request.vfyopt {
        say!(io.stderr, "parameter error \"", vfyopt, "\"");
        return false;
    }
    let name = target.unwrap_or(b"stdin");
    let names: Vec<&Name> = std::iter::once(&certificate)
        .chain(&request.untrusted)
        .flat_map(|certificate| [certificate.subject(), certificate.issuer()])
        .collect();
    store.include(&names);
    let download = Download {
        proxy: http::Proxy::new(None, None),
        ..Download::default()
    };
    let hook: &dyn Revocation = if request.crl_download {
        &download
    } else {
        &NoRevocation
    };
    let report = verify_report_with_lookups(
        &certificate,
        &request.untrusted,
        store.store(),
        options,
        hook,
        Continuation::Verify,
        lookups,
    );
    for url in download.failed.take() {
        say!(io.stderr, "Unable to load CRL via CDP from ", url);
    }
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
    if request.validation.policy_print
        && request.validation.policy_option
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

/// `-crl_download`: the CRL at the first `http://` URI among a
/// certificate's CRL distribution points, fetched with GET as both oracles
/// fetch it ([`http::fetch`]), each URI that gave none recorded for the
/// oracle's message; URIs of other schemes and the points after the first
/// such URI are not tried, as in both oracles
/// (docs/research/cli-verify.md, "`-crl_download`").
///
/// Both oracles download each certificate's CRL once per target. The
/// library looks at a certificate's CRLs again when it reports on a path
/// that failed, so what each download gave is kept per target: a failure,
/// or the CRL while the CRLs kept hold at most [`KEEP`] bytes of DER. A
/// CRL past that is dropped once its check ends, and downloaded again if
/// the library asks for it again, so memory stays flat however many CRLs
/// a path downloads.
#[derive(Default)]
struct Download {
    failed: RefCell<Vec<String>>,
    /// What each certificate's download gave, by the certificate's DER.
    outcomes: RefCell<Vec<(Vec<u8>, Outcome)>>,
    /// The bytes of DER the kept CRLs hold.
    kept: Cell<usize>,
    /// The proxy the environment names, as 4.1.1 takes it.
    proxy: http::Proxy,
}

/// The most bytes of DER the CRLs [`Download`] keeps for a target may
/// hold: one CRL of the largest size a download takes.
const KEEP: usize = http::MAX_CRL;

/// What a certificate's download gave.
enum Outcome {
    /// No CRL; the URI has been named for the message, if there was one.
    Failed,
    /// A CRL, kept.
    Kept(Box<CertificateRevocationList>),
    /// A CRL, not kept for want of room.
    Dropped,
}

impl Outcome {
    /// What to give when the library asks again: the CRL kept or none, or
    /// `None` when the download must run again.
    fn again(&self) -> Option<Option<CertificateRevocationList>> {
        match self {
            Self::Failed => Some(None),
            Self::Kept(crl) => Some(Some(CertificateRevocationList::clone(crl))),
            Self::Dropped => None,
        }
    }
}

impl Revocation for Download {
    fn check(
        &self,
        _: &[&Certificate],
        _: usize,
        _: oxi_ssl::asn1::DateTime,
    ) -> Result<(), VerifyError> {
        Ok(())
    }

    fn crls(&self, certificate: &Certificate) -> Option<Vec<CertificateRevocationList>> {
        let key = certificate.to_der();
        let again = self
            .outcomes
            .borrow()
            .iter()
            .find(|(seen, _)| seen == key)
            .map(|(_, outcome)| outcome.again());
        let crl = match again {
            Some(Some(given)) => given,
            Some(None) => self.fetch(certificate),
            None => self.first(key, certificate),
        };
        Some(crl.into_iter().collect())
    }
}

impl Download {
    /// The first download for a certificate, its outcome kept.
    fn first(&self, key: &[u8], certificate: &Certificate) -> Option<CertificateRevocationList> {
        let crl = self.fetch(certificate);
        let outcome = match &crl {
            None => Outcome::Failed,
            Some(crl) if crl.to_der().len() <= KEEP.saturating_sub(self.kept.get()) => {
                self.kept.set(self.kept.get() + crl.to_der().len());
                Outcome::Kept(Box::new(crl.clone()))
            }
            Some(_) => Outcome::Dropped,
        };
        self.outcomes.borrow_mut().push((key.to_vec(), outcome));
        crl
    }

    fn fetch(&self, certificate: &Certificate) -> Option<CertificateRevocationList> {
        let uri = first_http_uri(certificate)?;
        let crl = Url::parse(uri.as_bytes())
            .and_then(|url| {
                let deadline = Instant::now() + http::CRL_TIME;
                http::fetch(&url, http::MAX_CRL, deadline, &self.proxy).ok()
            })
            .and_then(|der| CertificateRevocationList::from_der(&der).ok());
        if crl.is_none() {
            self.failed.borrow_mut().push(uri);
        }
        crl
    }
}

/// The first `http://` URI among the full names of a certificate's CRL
/// distribution points, each read up to its first NUL, as both oracles
/// read it, fetch it, and name it when it gives no CRL.
fn first_http_uri(certificate: &Certificate) -> Option<String> {
    let points: CrlDistributionPoints = certificate.extensions().find().ok().flatten()?;
    points
        .0
        .into_iter()
        .filter_map(|point| match point.distribution_point {
            Some(DistributionPointName::FullName(names)) => Some(names),
            _ => None,
        })
        .flatten()
        .find_map(|name| match name {
            GeneralName::Uri(uri) => {
                let uri = uri.split('\0').next().unwrap_or_default();
                uri.starts_with("http://").then(|| uri.to_string())
            }
            _ => None,
        })
}

/// The certificate in a target file, or stdin: the first in PEM text, or
/// DER bytes; or the oracle's message for a file that does not open or
/// holds none. Stdin past 16 MiB holds none, where the oracle reads
/// `/dev/zero` for as long as it lasts.
fn load_target(target: Option<&[u8]>, io: &mut Io<'_>) -> Option<Certificate> {
    const WHAT: &str = "certificate file";
    let bytes = match target {
        Some(name) => read_file(&store_path(name), name, WHAT, io).ok()?,
        None => read_capped(&mut io.stdin, 0).unwrap_or_default(),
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

/// `-show_chain`: each certificate of the chain that verified, those
/// below the first one the trust store supplied marked, as
/// [`ChainCertificate::untrusted`](oxi_ssl::x509::ChainCertificate::untrusted)
/// says.
fn print_chain(report: &VerifyReport, flags: NameFlags, io: &mut Io<'_>) {
    say!(io.stdout, "Chain:");
    for (depth, entry) in report.chain().iter().enumerate() {
        let mark = if entry.untrusted() {
            " (untrusted)"
        } else {
            ""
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
pub(super) fn print_policies(sets: &PolicySets, io: &mut Io<'_>) {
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
