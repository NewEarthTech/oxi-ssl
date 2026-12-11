//! What `verify`, `s_client` and `s_server` share about checking a chain:
//! the validation options of openssl-verification-options(1), the trust
//! store they load, the files they read it from, and `-crl_download`'s
//! CRLs.
//!
//! Each option acts where it stands on the command line, as the oracle's
//! do: `-purpose`, `-policy` and `-verify_name` are checked as they are
//! read, and the first one that fails ends the command. The messages name
//! the command that read them.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Instant;

use oxi_ssl::asn1::DateTime;
use oxi_ssl::x509::{
    CRL_PEM_LABEL, Certificate, CertificateRevocationList, CrlCheck, CrlDistributionPoints,
    DEFAULT_MAX_DEPTH, DistributionPointName, GeneralName, HashedDirectory, Name, Purpose,
    ReferenceIdentity, Revocation, TrustStore, VerifyError, VerifyOptions, date_time_from_unix,
    subject_hash,
};

use crate::Io;
use crate::commands::strerror;
use crate::http::{self, Url};
use crate::keys::file::{read_file_capped, read_file_or_empty};
use crate::opts::{self, Entry, Value};

/// The validation options, in the order every command's `-help` lists
/// them, without the ones oxi-ssl does not take (the Suite B modes and
/// `-allow_proxy_certs`, which ADR 0012 places out).
pub const VALIDATION: [Entry; 26] = [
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
    Entry::flag(
        "x509_strict",
        "disable certificate compatibility work-arounds",
    ),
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
];

/// The entries of `parts`, one after another, as one table: a command's
/// option table built from shared sections. `N` must be the sum of the
/// parts' lengths.
pub const fn join<const N: usize>(parts: &[&[Entry]]) -> [Entry; N] {
    let mut out = [Entry::Section(""); N];
    let mut at = 0;
    let mut part = 0;
    while part < parts.len() {
        let mut index = 0;
        while index < parts[part].len() {
            out[at] = parts[part][index];
            at += 1;
            index += 1;
        }
        part += 1;
    }
    assert!(at == N, "the parts do not fill the table");
    out
}

/// Why a command stopped, with what it printed already: its exit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop(pub u8);

/// The reference identities: the last of each kind given counts, as each
/// option replaces the one before.
#[derive(Clone, Default)]
pub struct Identities {
    /// `-verify_hostname`.
    pub host: Option<ReferenceIdentity>,
    /// `-verify_email`.
    pub email: Option<ReferenceIdentity>,
    /// `-verify_ip`.
    pub ip: Option<ReferenceIdentity>,
}

impl Identities {
    /// The identities given, host name first.
    pub fn all(&self) -> impl Iterator<Item = &ReferenceIdentity> {
        [&self.host, &self.email, &self.ip].into_iter().flatten()
    }
}

/// What the validation options set.
#[derive(Clone)]
pub struct Validation {
    /// The path validation settings; the time is the clock's unless
    /// `-attime` set it.
    pub options: VerifyOptions,
    /// Whether `-attime` set the time.
    pub fixed_time: bool,
    /// The reference identities.
    pub identities: Identities,
    /// The host name `-verify_hostname` gave, as given.
    pub hostname: Option<String>,
    /// A policy option was given, so OpenSSL processes policies and
    /// `-policy_print` has sets to print.
    pub policy_option: bool,
    /// `-policy_print`.
    pub policy_print: bool,
}

impl Validation {
    /// The defaults, at the clock's time.
    ///
    /// # Errors
    ///
    /// [`Stop`] when the clock's time cannot be a validation time.
    pub fn new() -> Result<Self, Stop> {
        Ok(Self {
            options: VerifyOptions::new(time_at(now())?),
            fixed_time: false,
            identities: Identities::default(),
            hostname: None,
            policy_option: false,
            policy_print: false,
        })
    }

    /// Acts on the validation option `name`, where it stands, and returns
    /// whether it was one; `command` prefixes the messages.
    ///
    /// # Errors
    ///
    /// [`Stop`] after the oracle's message for a value it refuses.
    pub fn option(
        &mut self,
        command: &str,
        name: &str,
        value: &[u8],
        io: &mut Io<'_>,
    ) -> Result<bool, Stop> {
        let text = std::str::from_utf8(value).ok();
        let options = &mut self.options;
        match name {
            "policy" => {
                let Some(oid) = crate::x509v3::object(value) else {
                    say!(io.stderr, command, ": Invalid Policy ", value);
                    return Err(Stop(1));
                };
                options.initial_policies.push(oid);
                self.policy_option = true;
            }
            "purpose" => {
                let Some(purpose) = text.and_then(Purpose::from_name) else {
                    say!(io.stderr, command, ": Invalid purpose ", value);
                    return Err(Stop(1));
                };
                options.purpose = Some(purpose);
            }
            "verify_name" => {
                let Some(named) = text.and_then(named_purpose) else {
                    say!(io.stderr, command, ": Invalid verify name ", value);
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
            "attime" => {
                options.time = time_at(number(value))?;
                self.fixed_time = true;
            }
            // The oracle refuses an identity it cannot use with no message.
            "verify_hostname" => {
                (self.identities.host, self.hostname) = match text {
                    Some("") => (None, None),
                    text => (
                        Some(identity(text, ReferenceIdentity::dns)?),
                        text.map(String::from),
                    ),
                };
            }
            "verify_email" => {
                self.identities.email = Some(identity(text, ReferenceIdentity::email)?);
            }
            "verify_ip" => self.identities.ip = Some(identity(text, ReferenceIdentity::ip)?),
            "ignore_critical" => options.ignore_critical = true,
            "crl_check" if options.crl_check != CrlCheck::All => {
                options.crl_check = CrlCheck::Target
            }
            "crl_check" => {}
            "crl_check_all" => options.crl_check = CrlCheck::All,
            "use_deltas" => options.use_deltas = true,
            "extended_crl" => options.extended_crl = true,
            "no_check_time" => options.no_check_time = true,
            "policy_check" => self.policy_option = true,
            "explicit_policy" => {
                options.explicit_policy = true;
                self.policy_option = true;
            }
            "inhibit_any" => {
                options.inhibit_any_policy = true;
                self.policy_option = true;
            }
            "inhibit_map" => {
                options.inhibit_policy_mapping = true;
                self.policy_option = true;
            }
            "policy_print" => self.policy_print = true,
            "check_ss_sig" => options.check_self_signature = true,
            "x509_strict" => options.x509_strict = true,
            "partial_chain" => options.partial_chain = true,
            // Trusted-first is how paths are always built, and the
            // deprecated flags do nothing.
            "trusted_first" | "issuer_checks" | "no_alt_chains" => {}
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The settings with every identity given, at `now` unless `-attime`
    /// fixed the time.
    pub fn options_at(&self, now: i64) -> VerifyOptions {
        let mut options = self.options.clone();
        if !self.fixed_time
            && let Ok(time) = time_at(now)
        {
            options.time = time;
        }
        options.identities.extend(self.identities.all().cloned());
        options
    }
}

/// An integer option's value, which the option table has checked.
pub fn number(value: &[u8]) -> i64 {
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
pub fn named_purpose(name: &str) -> Option<Option<Purpose>> {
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
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// The validation time `seconds` after 1970, held to the years 0 to 9999
/// a certificate's dates can name.
///
/// # Errors
///
/// [`Stop`] when no such time can be made, which the clamp rules out.
pub fn time_at(seconds: i64) -> Result<DateTime, Stop> {
    const FIRST: i64 = -62_167_219_200;
    const LAST: i64 = 253_402_300_799;
    date_time_from_unix(seconds.clamp(FIRST, LAST)).map_err(|_| Stop(1))
}

/// The trust store a command line asks for.
#[derive(Default)]
pub struct Trust<'a> {
    /// The last `-CAfile`, `-CApath` and `-CAstore`: each replaces the one
    /// before.
    pub ca_file: Option<&'a [u8]>,
    /// `-CApath`.
    pub ca_path: Option<&'a [u8]>,
    /// `-CAstore`.
    pub ca_store: Option<&'a [u8]>,
    /// `-no-CAfile`.
    pub no_ca_file: bool,
    /// `-no-CApath`.
    pub no_ca_path: bool,
    /// The contents of every `-trusted`, read and checked as each was
    /// given; when any was given, they are the whole store.
    pub trusted: Option<Vec<Vec<u8>>>,
    /// The contents of every CRL file, read and checked as each was given.
    pub crls: Vec<Vec<u8>>,
}

impl<'a> Trust<'a> {
    /// Records the trust option `name`, and returns whether it was one.
    pub fn option(&mut self, name: &str, value: &'a [u8]) -> bool {
        match name {
            "CAfile" => self.ca_file = Some(value),
            "CApath" => self.ca_path = Some(value),
            "CAstore" => self.ca_store = Some(value),
            "no-CAfile" => self.no_ca_file = true,
            "no-CApath" => self.no_ca_path = true,
            // With no default store, `-no-CAstore` has nothing to turn off.
            "no-CAstore" => {}
            _ => return false,
        }
        true
    }
}

/// What failed while the trust store loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError<'a> {
    /// `-CAfile` named a file that holds no certificate or CRL.
    CaFile(&'a [u8]),
    /// `-CAstore` named a file that does not open.
    CaStore(&'a [u8]),
}

/// A file name given to an option that reads it as a store URI: a `file:`
/// URI names the path after it, `file://localhost/P` and `file:///P` the
/// absolute path `/P`.
pub fn store_path(name: &[u8]) -> Cow<'_, Path> {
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
/// file it may not read. A folder reads as empty, holding nothing, and so
/// does a file past 16 MiB, which the oracle reads to its end, finding
/// nothing in a file of zeros, and reads without end from `/dev/zero`.
///
/// # Errors
///
/// [`Stop`] after the message.
pub fn read_file(path: &Path, name: &[u8], what: &str, io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
    read_file_or_empty(path).map_err(|error| unopened(&error, name, what, io))
}

/// Says the oracle's message for the file `name`, holding `what`, when
/// its file store cannot be fetched under the `-propquery`: the file is not
/// opened, so no reason follows.
pub fn unfetched(name: &[u8], what: &str, io: &mut Io<'_>) -> Stop {
    say!(
        io.stderr,
        "Could not open file or uri for loading ",
        what,
        " from ",
        name
    );
    Stop(1)
}

/// Says the oracle's message for the file `name`, holding `what`, that
/// did not open with `error`: a reason after the name, except for a file
/// it may not read.
pub fn unopened(error: &std::io::Error, name: &[u8], what: &str, io: &mut Io<'_>) -> Stop {
    let reason = if error.kind() == ErrorKind::PermissionDenied {
        String::new()
    } else {
        format!(": {}", strerror(error))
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
}

/// Every certificate in PEM text, or the one certificate DER bytes hold;
/// nothing when they hold none.
pub fn certificates(bytes: &[u8]) -> Vec<Certificate> {
    if is_pem(bytes) {
        Certificate::from_pem_all(bytes).unwrap_or_default()
    } else {
        Certificate::from_der(bytes)
            .map(|c| vec![c])
            .unwrap_or_default()
    }
}

/// Whether `bytes` hold a PEM block.
pub fn is_pem(bytes: &[u8]) -> bool {
    bytes.windows(11).any(|window| window == b"-----BEGIN ")
}

/// Loads a file of certificates, named in the messages as `what`.
///
/// # Errors
///
/// [`Stop`] after the oracle's message for a file that does not open or
/// holds no certificate.
pub fn load_certificates(
    name: &[u8],
    what: &str,
    io: &mut Io<'_>,
) -> Result<Vec<Certificate>, Stop> {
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
///
/// # Errors
///
/// As for [`load_certificates`].
pub fn load_trusted(name: &[u8], io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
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

/// Reads a file of CRLs, named in the messages as `what`, which must hold
/// a CRL.
///
/// # Errors
///
/// As for [`load_certificates`].
pub fn load_crls(name: &[u8], what: &str, io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
    load_into_store(name, what, io, |store, bytes| {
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

/// The file the oracles read with no `-CAfile`: `SSL_CERT_FILE`, or the
/// system bundle.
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

/// The folders the oracles look in with no `-CApath`: `SSL_CERT_DIR`, a
/// list, or the system's.
fn default_dirs() -> Vec<PathBuf> {
    match std::env::var_os("SSL_CERT_DIR") {
        Some(list) => std::env::split_paths(&list).collect(),
        None if cfg!(unix) => vec![PathBuf::from("/etc/ssl/certs")],
        None => Vec::new(),
    }
}

impl<'a> Trust<'a> {
    /// The trust store with every file of its folders: what a TLS peer's
    /// chain, not known when the store loads, may need.
    ///
    /// # Errors
    ///
    /// As for [`Trust::open`].
    pub fn load(&self) -> Result<TrustStore, StoreError<'a>> {
        self.open().map(|sources| sources.store_for(None))
    }

    /// The trust store's sources: the CRLs, then `-trusted`'s certificates
    /// alone, or `-CAfile`, `-CApath` and `-CAstore`, the first two in their
    /// default forms unless told not to. The files are read now and the
    /// folders listed, their files read when [`Sources::lazy`] knows which
    /// a verification needs. A default that does not load adds nothing.
    ///
    /// # Errors
    ///
    /// [`StoreError`] for a `-CAfile` that holds neither a certificate nor
    /// a CRL and a `-CAstore` file that does not open; the caller says so
    /// in its command's words.
    pub fn open(&self) -> Result<Sources, StoreError<'a>> {
        let mut held = TrustStore::new();
        for crls in &self.crls {
            let _ = held.add_crl_file_contents(crls);
        }
        if let Some(trusted) = &self.trusted {
            for contents in trusted {
                let _ = held.add_ca_file_contents(contents);
            }
            return Ok(Sources::new(held, &[]));
        }
        match self.ca_file {
            Some(name) => {
                // The file loads when it holds a certificate or a CRL,
                // which a store of its own counts; one past 16 MiB holds
                // neither, as the oracle finds `/dev/zero` at once.
                let bytes = read_file_capped(&opts::path(name)).unwrap_or_default();
                let mut probe = TrustStore::new();
                let certificates = probe.add_ca_file_contents(&bytes).unwrap_or(0);
                if certificates + probe.crls().count() == 0 {
                    return Err(StoreError::CaFile(name));
                }
                let _ = held.add_ca_file_contents(&bytes);
            }
            None if !self.no_ca_file => {
                if let Some(bytes) = default_file().and_then(|path| read_file_capped(&path).ok()) {
                    let _ = held.add_ca_file_contents(&bytes);
                }
            }
            None => {}
        }
        let mut folders = match self.ca_path {
            Some(name) => vec![opts::path(name).into_owned()],
            None if !self.no_ca_path => default_dirs(),
            None => Vec::new(),
        };
        if let Some(name) = self.ca_store {
            let path = store_path(name);
            if path.is_dir() {
                folders.push(path.into_owned());
            } else {
                // A file past 16 MiB holds nothing the store takes, as the
                // oracle's store finds nothing in `/dev/zero`.
                let Ok(bytes) = read_file_or_empty(&path) else {
                    return Err(StoreError::CaStore(name));
                };
                let _ = held.add_ca_file_contents(&bytes);
            }
        }
        Ok(Sources::new(held, &folders))
    }
}

/// Where a trust store comes from: the files read, and the hashed folders
/// (`-CApath`, a `-CAstore` folder), whose files are read only for the
/// name hashes a verification can look up, as both oracles open them.
pub struct Sources {
    /// The CRLs, then `-trusted`, or `-CAfile` and a `-CAstore` file.
    held: TrustStore,
    /// The hashed folders, each listed once; one that does not list holds
    /// nothing.
    folders: Vec<HashedDirectory>,
}

impl Sources {
    fn new(held: TrustStore, folders: &[PathBuf]) -> Self {
        Self {
            held,
            folders: folders
                .iter()
                .filter_map(|folder| HashedDirectory::list(folder).ok())
                .collect(),
        }
    }

    /// The trust store for a verification of certificates and CRLs with
    /// the names `looked_up` gives ([`Lazy::include`]), or with every file
    /// of the folders for `None`.
    pub fn store_for(&self, looked_up: Option<&[&Name]>) -> TrustStore {
        match looked_up {
            Some(names) => {
                let mut lazy = self.lazy(DEFAULT_MAX_DEPTH, true);
                lazy.include(names);
                lazy.store
            }
            None => {
                let mut store = self.held.clone();
                for folder in &self.folders {
                    for hash in folder.hashes() {
                        let _ = store.add_hashed_directory(folder, hash);
                    }
                }
                store
            }
        }
    }

    /// A trust store that reads the folders' files as verifications whose
    /// chains are at most `max_depth` intermediates long need them
    /// ([`Lazy::include`]); with `crl_issuers`, as `-extended_crl` needs
    /// them, where a CRL may come from an issuer off the path, also the
    /// files a lookup can reach from a CRL's issuer.
    pub fn lazy(&self, max_depth: usize, crl_issuers: bool) -> Lazy<'_> {
        let mut held: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for certificate in self.held.certificates() {
            held.entry(subject_hash(certificate.subject()))
                .or_default()
                .push(subject_hash(certificate.issuer()));
        }
        let mut lazy = Lazy {
            folders: &self.folders,
            store: self.held.clone(),
            levels: max_depth.saturating_add(1),
            crl_issuers,
            reached: BTreeMap::new(),
            next: BTreeMap::new(),
            held,
        };
        let issuers: Vec<u32> = self
            .held
            .crls()
            .filter(|_| crl_issuers)
            .map(|crl| subject_hash(crl.issuer()))
            .collect();
        lazy.reach(issuers);
        lazy
    }
}

/// A trust store whose hashed folders' files are read as the
/// verifications against it need them: each hash's files once, when a
/// lookup can open them, the folders listed once. Both oracles open a
/// folder's files only for the name hashes they look up, and keep what
/// they opened for the command's later verifications, which
/// [`oxi_ssl::x509::Lookups`] records; this store reads the files those
/// lookups can open, so what it holds and nothing more is what an
/// unlimited store would give.
pub struct Lazy<'s> {
    folders: &'s [HashedDirectory],
    store: TrustStore,
    /// How many issuers a lookup can follow from a name it starts at: a
    /// chain's `-verify_depth` intermediates, and one more, as a CRL
    /// issuer's own chain starts above the name its CRL gives.
    levels: usize,
    /// Whether a CRL's issuer starts a chain of its own: only an
    /// `-extended_crl` verification uses a CRL signed off the path.
    crl_issuers: bool,
    /// Each hash reached, with the fewest issuers followed to it.
    reached: BTreeMap<u32, usize>,
    /// Each hash whose files were read, with the hashes a lookup can go on
    /// to from what they hold: the issuers of its certificates, and of its
    /// CRLs, each with whether a chain starts there afresh (a CRL's issuer,
    /// or a certificate filed under another hash, which a later lookup of
    /// its own name, at any depth, may find).
    next: BTreeMap<u32, Vec<(u32, bool)>>,
    /// The issuers of the certificates held, by their subjects' hashes.
    held: BTreeMap<u32, Vec<u32>>,
}

impl Lazy<'_> {
    /// Reads the files a verification of certificates and CRLs with these
    /// names can open, beyond those read already: the files of every name
    /// hash a lookup can reach from them, from every CRL's issuer, and from
    /// every certificate a file filed under another hash, following each
    /// certificate's issuer, through the folders and the certificates held,
    /// as far as a chain may go.
    pub fn include(&mut self, names: &[&Name]) {
        self.reach(names.iter().map(|name| subject_hash(name)).collect());
    }

    /// The store, with every file read so far.
    pub fn store(&self) -> &TrustStore {
        &self.store
    }

    /// Reaches `starts` and what a lookup can follow from them, each hash
    /// with the fewest issuers followed, reading each hash's files the
    /// first time it is reached.
    fn reach(&mut self, starts: Vec<u32>) {
        let mut queue: BTreeSet<(usize, u32)> = starts.into_iter().map(|hash| (0, hash)).collect();
        while let Some((level, hash)) = queue.pop_first() {
            if self.reached.get(&hash).is_some_and(|&known| known <= level) {
                continue;
            }
            self.reached.insert(hash, level);
            let filed = self.read(hash);
            let held = self.held.get(&hash).into_iter().flatten();
            for (to, fresh) in filed
                .iter()
                .copied()
                .chain(held.map(|&issuer| (issuer, false)))
            {
                let at = if fresh { 0 } else { level.saturating_add(1) };
                if at <= self.levels && self.reached.get(&to).is_none_or(|&known| at < known) {
                    queue.insert((at, to));
                }
            }
        }
    }

    /// The files of `hash` in every folder, read once, and the hashes a
    /// lookup can go on to from what they hold.
    fn read(&mut self, hash: u32) -> Vec<(u32, bool)> {
        if let Some(next) = self.next.get(&hash) {
            return next.clone();
        }
        for folder in self.folders {
            let _ = self.store.add_hashed_directory(folder, hash);
        }
        let certificates = self.store.filed_certificates(hash).map(|certificate| {
            (
                subject_hash(certificate.issuer()),
                subject_hash(certificate.subject()) != hash,
            )
        });
        let crls = self
            .store
            .filed_crls(hash)
            .filter(|_| self.crl_issuers)
            .map(|crl| (subject_hash(crl.issuer()), true));
        let next: Vec<(u32, bool)> = certificates.chain(crls).collect();
        self.next.insert(hash, next.clone());
        next
    }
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
/// or the CRL while the CRLs kept hold at most `KEEP` bytes of DER. A
/// CRL past that is dropped once its check ends, and downloaded again if
/// the library asks for it again, so memory stays flat however many CRLs
/// a path downloads.
#[derive(Default)]
pub struct Download {
    /// Each URI that gave no CRL, with the DER of the certificate that
    /// named it.
    failed: RefCell<Vec<(Vec<u8>, String)>>,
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
    /// A download through the proxy the environment names, as 4.1.1 takes
    /// it, with nothing fetched yet.
    pub fn new() -> Self {
        Self {
            proxy: http::Proxy::new(None, None),
            ..Self::default()
        }
    }

    /// Each URI that gave no CRL since the last call, in the order they
    /// were tried, with the DER of the certificate that named it.
    pub fn take_failed(&self) -> Vec<(Vec<u8>, String)> {
        self.failed.take()
    }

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
            self.failed
                .borrow_mut()
                .push((certificate.to_der().to_vec(), uri));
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

#[cfg(test)]
mod tests {
    use super::{Trust, VALIDATION, join, named_purpose, store_path, time_at};
    use crate::opts::Entry;
    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::ed25519::SigningKey;
    use oxi_ssl::x509::name::attribute::COMMON_NAME;
    use oxi_ssl::x509::{
        Algorithm, AttributeValue, Certificate, CertificateBuilder, CrlBuilder, Name, Purpose,
        TrustStore, Validity, subject_hash,
    };
    use std::path::{Path, PathBuf};

    fn name(text: &str) -> Name {
        Name::from_attributes([(COMMON_NAME, AttributeValue::Utf8(text.into()))])
    }

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::from(SigningKey::from_seed(&[seed; 32]))
    }

    fn sign(key: &PrivateKey) -> Algorithm {
        Algorithm::for_key(key.algorithm(), None).expect("Ed25519")
    }

    /// A certificate for `subject` under key `seed`, signed by `issuer`'s.
    fn certificate(subject: &str, seed: u8, issuer: &str, issuer_seed: u8) -> Certificate {
        let validity = Validity::new(
            DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let issuer_key = key(issuer_seed);
        CertificateBuilder::new(
            u64::from(seed).into(),
            name(issuer),
            validity,
            name(subject),
            &key(seed).public_key(),
        )
        .sign_deterministic(&issuer_key, sign(&issuer_key))
        .expect("sign")
    }

    /// A folder of its own for `test`, emptied.
    fn folder(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("folder");
        dir
    }

    /// Files `contents` in `dir` under the hash of `name`, as `rehash`
    /// would: `H.0` for certificates, `H.r0` for CRLs.
    fn file(dir: &Path, name: &Name, crl: bool, contents: &[u8]) {
        let kind = if crl { "r" } else { "" };
        let path = dir.join(format!("{:08x}.{kind}0", subject_hash(name)));
        std::fs::write(path, contents).expect("written");
    }

    fn ders(store: &TrustStore) -> Vec<&[u8]> {
        let mut ders: Vec<&[u8]> = store.certificates().map(Certificate::to_der).collect();
        ders.sort_unstable();
        ders
    }

    fn sorted(certificates: &[&Certificate]) -> Vec<Vec<u8>> {
        let mut ders: Vec<Vec<u8>> = certificates.iter().map(|c| c.to_der().to_vec()).collect();
        ders.sort_unstable();
        ders
    }

    #[test]
    fn a_folder_opens_only_the_hashes_a_chain_can_look_up() {
        let root = certificate("root", 1, "root", 1);
        let upper = certificate("upper", 5, "root", 1);
        let middle = certificate("middle", 2, "upper", 5);
        let leaf = certificate("leaf", 3, "middle", 2);
        let other = certificate("other", 4, "other", 4);
        let dir = folder("capath-lookups");
        for stored in [&root, &upper, &middle, &other] {
            file(&dir, stored.subject(), false, stored.to_pem().as_bytes());
        }
        file(&dir, &name("broken"), false, b"not a certificate");
        file(&dir, &name("broken"), true, b"not a CRL");
        let path = dir.to_string_lossy().into_owned();
        let trust = Trust {
            ca_path: Some(path.as_bytes()),
            no_ca_file: true,
            ..Trust::default()
        };
        let sources = trust.open().expect("opens");
        let chain = sources.store_for(Some(&[leaf.subject(), leaf.issuer()]));
        let every = sources.store_for(None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ders(&chain), sorted(&[&root, &upper, &middle]));
        assert_eq!(ders(&every), sorted(&[&root, &upper, &middle, &other]));
    }

    #[test]
    fn a_folder_opens_the_issuers_of_held_certificates_and_crls() {
        let root = certificate("root", 1, "root", 1);
        let middle = certificate("middle", 2, "root", 1);
        let leaf = certificate("leaf", 3, "middle", 2);
        let signer = certificate("signer", 5, "signer", 5);
        let filer = certificate("filer", 6, "filer", 6);
        let other = certificate("other", 4, "other", 4);
        let dir = folder("capath-held");
        for stored in [&root, &signer, &filer, &other] {
            file(&dir, stored.subject(), false, stored.to_pem().as_bytes());
        }
        let crl = |issuer: &str, seed: u8| {
            CrlBuilder::new(
                name(issuer),
                DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            )
            .sign_deterministic(&key(seed), sign(&key(seed)))
            .expect("CRL")
            .to_pem()
        };
        // A CRL file of the middle's hash, signed by another issuer.
        file(&dir, middle.subject(), true, crl("filer", 6).as_bytes());
        let ca_file = dir.join("ca.pem");
        std::fs::write(&ca_file, middle.to_pem()).expect("written");
        let ca_file = ca_file.to_string_lossy().into_owned();
        let path = dir.to_string_lossy().into_owned();
        let trust = Trust {
            ca_file: Some(ca_file.as_bytes()),
            ca_path: Some(path.as_bytes()),
            crls: vec![crl("signer", 5).into_bytes()],
            ..Trust::default()
        };
        let sources = trust.open().expect("opens");
        let store = sources.store_for(Some(&[leaf.subject(), leaf.issuer()]));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ders(&store), sorted(&[&middle, &root, &signer, &filer]));
    }

    /// A lazy store reads what lookups from the names given can reach: a
    /// chain's issuers `-verify_depth` + 1 levels up, and from the issuer
    /// of a certificate filed under another hash, or of a CRL under
    /// `-extended_crl`, as many again, since a later lookup may reach either
    /// at any depth.
    #[test]
    fn a_lazy_store_reads_what_lookups_can_reach() {
        let chain: Vec<Certificate> = (1..=5u8)
            .map(|n| {
                let issuer = format!("c{}", n + 1);
                certificate(&format!("c{n}"), n, &issuer, n + 1)
            })
            .collect();
        let leaf = certificate("leaf", 9, "c1", 1);
        let misfiled = certificate("m", 20, "p", 21);
        let above_misfiled: Vec<Certificate> = ["p", "q", "r", "s"]
            .windows(2)
            .zip(21u8..)
            .map(|(pair, seed)| certificate(pair[0], seed, pair[1], seed + 1))
            .collect();
        let above_crl: Vec<Certificate> = ["x", "y", "z", "w", "v"]
            .windows(2)
            .zip(31u8..)
            .map(|(pair, seed)| certificate(pair[0], seed, pair[1], seed + 1))
            .collect();
        let dir = folder("capath-reach");
        for stored in chain
            .iter()
            .skip(1)
            .chain(&above_misfiled)
            .chain(&above_crl)
        {
            file(&dir, stored.subject(), false, stored.to_pem().as_bytes());
        }
        let first = [chain[0].to_pem(), misfiled.to_pem()].concat();
        file(&dir, chain[0].subject(), false, first.as_bytes());
        let crl = CrlBuilder::new(name("x"), DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"))
            .sign_deterministic(&key(31), sign(&key(31)))
            .expect("CRL");
        file(&dir, chain[0].subject(), true, crl.to_pem().as_bytes());
        let path = dir.to_string_lossy().into_owned();
        let trust = Trust {
            ca_path: Some(path.as_bytes()),
            no_ca_file: true,
            ..Trust::default()
        };
        let sources = trust.open().expect("opens");
        let mut lazy = sources.lazy(1, true);
        lazy.include(&[leaf.subject(), leaf.issuer()]);
        let store = lazy.store();
        let held = |certificate: &Certificate| store.contains(certificate);
        // Levels 0 to 2 of the chain: c1's file, c2's, c3's.
        assert_eq!(
            chain.iter().map(held).collect::<Vec<_>>(),
            [true, true, true, false, false]
        );
        // m, misfiled in c1's file, is in the store, though no lookup of
        // its name finds it there; from its issuer p, levels 0 to 2 again.
        assert_eq!(
            store
                .filed_certificates(subject_hash(chain[0].subject()))
                .count(),
            2
        );
        assert_eq!(
            above_misfiled.iter().map(held).collect::<Vec<_>>(),
            [true, true, true]
        );
        // From the CRL's issuer x, at level 0 as the start of its own
        // chain, levels 0 to 2 again: x, y and z, not w.
        assert_eq!(
            above_crl.iter().map(held).collect::<Vec<_>>(),
            [true, true, true, false]
        );
        let mut shallow = sources.lazy(0, false);
        shallow.include(&[leaf.subject(), leaf.issuer()]);
        assert_eq!(
            chain
                .iter()
                .map(|c| shallow.store().contains(c))
                .collect::<Vec<_>>(),
            [true, true, false, false, false]
        );
        // Without -extended_crl no CRL's issuer is followed.
        assert!(!above_crl.iter().any(|c| shallow.store().contains(c)));
        let _ = std::fs::remove_dir_all(&dir);
    }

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

    #[test]
    fn joined_tables_keep_every_entry_in_order() {
        const HEAD: [Entry; 1] = [Entry::Section("General options")];
        const ALL: [Entry; 27] = join(&[&HEAD, &VALIDATION]);
        let names: Vec<String> = ALL
            .iter()
            .map(|entry| match entry {
                Entry::Section(title) => (*title).to_string(),
                Entry::Opt(opt) => opt.name.to_string(),
                Entry::Param(name, _) => (*name).to_string(),
                Entry::Note(text) | Entry::Text(text) => (*text).to_string(),
            })
            .collect();
        assert_eq!(names.first().map(String::as_str), Some("General options"));
        assert_eq!(names.get(1).map(String::as_str), Some("policy"));
        assert_eq!(names.last().map(String::as_str), Some("no_check_time"));
    }

    /// Certificate and CRL files past 16 MiB, and stdin past it, hold
    /// nothing, where the oracle reads a long file to its end, finding the
    /// certificates this one starts with, and reads `/dev/zero` without
    /// end; a store finds nothing in them, as the oracle's finds nothing in
    /// `/dev/zero`. Each read stops at the bound.
    #[test]
    fn long_certificate_files_hold_nothing() {
        use crate::commands::testing::run;
        use crate::keys::file::flood::{self, TAKEN};

        const FILES: &str = "../../rust/app-cases/files/verify";
        let root = format!("{FILES}/root.pem");
        let int = format!("{FILES}/int.pem");
        let leaf = format!("{FILES}/leaf.pem");
        let chain: Vec<u8> = [&root, &int]
            .iter()
            .flat_map(|path| std::fs::read(path).expect("fixture"))
            .collect();
        let crl = std::fs::read(format!("{FILES}/crl/root-and-crl.pem")).expect("fixture");
        let unfound = format!(
            "C=US, O=oxi-ssl, CN=int\nerror 20 at 1 depth lookup: unable to get local issuer certificate\nerror {leaf}: verification failed\n"
        );
        // Each named file read as the chain, then as the CRL.
        let check = |chain: &str, crl: &str| {
            let runs = [
                (
                    vec!["verify", "-CAfile", chain, "-untrusted", &int, &leaf],
                    1,
                    format!("Error loading file {chain}\n"),
                ),
                (
                    vec!["verify", "-CAstore", chain, "-untrusted", &int, &leaf],
                    2,
                    unfound.clone(),
                ),
                (
                    vec!["verify", "-CAfile", &root, "-untrusted", chain, &leaf],
                    1,
                    format!("Could not find or decode untrusted certificates from {chain}\n"),
                ),
                (
                    vec!["verify", "-CAfile", &root, chain],
                    2,
                    format!("Could not find or decode certificate file from {chain}\n"),
                ),
                (
                    vec!["crl", "-in", crl, "-noout"],
                    1,
                    format!("Could not find or decode CRL from {crl}\n"),
                ),
            ];
            for (args, code, err) in runs {
                let (got, _, said) = run(&args, b"");
                assert_eq!((got, said), (code, err), "{args:?}");
            }
        };
        let big_chain = flood::oversized("verification-chain", &chain);
        let big_crl = flood::oversized("verification-crl", &crl);
        check(&big_chain.name(), &big_crl.name());
        #[cfg(unix)]
        check("/dev/zero", "/dev/zero");
        for (args, code, err) in [
            (
                &["verify", "-CAfile", &root][..],
                2,
                "Could not find or decode certificate file from <stdin>\n",
            ),
            (
                &["crl", "-noout"],
                1,
                "Could not find or decode CRL from <stdin>\n",
            ),
        ] {
            let (got, _, said, taken) = flood::run(args);
            assert_eq!((got, said.as_str()), (code, err), "{args:?}");
            assert!(taken <= TAKEN, "{taken} bytes of stdin taken");
        }
    }
}
