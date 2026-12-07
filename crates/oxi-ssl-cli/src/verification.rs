//! What `verify`, `s_client` and `s_server` share about checking a chain:
//! the validation options of openssl-verification-options(1), the trust
//! store they load, and the files they read it from.
//!
//! Each option acts where it stands on the command line, as the oracle's
//! do: `-purpose`, `-policy` and `-verify_name` are checked as they are
//! read, and the first one that fails ends the command. The messages name
//! the command that read them.

use std::borrow::Cow;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use oxi_ssl::asn1::{DateTime, ObjectIdentifier};
use oxi_ssl::x509::{
    CRL_PEM_LABEL, Certificate, CrlCheck, Purpose, ReferenceIdentity, TrustStore, VerifyOptions,
    date_time_from_unix,
};

use crate::Io;
use crate::commands::strerror;
use crate::opts::{self, Entry, Value};

/// The validation options, in the order every command's `-help` lists
/// them, without the ones oxi-ssl does not take (`-x509_strict`, the
/// Suite B modes and `-allow_proxy_certs`).
pub const VALIDATION: [Entry; 25] = [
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
                let Some(oid) = text.and_then(|text| text.parse::<ObjectIdentifier>().ok()) else {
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
/// file it may not read. A folder reads as empty, holding nothing.
///
/// # Errors
///
/// [`Stop`] after the message.
pub fn read_file(path: &Path, name: &[u8], what: &str, io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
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
    /// The trust store: the CRLs, then `-trusted`'s certificates alone, or
    /// `-CAfile`, `-CApath` and `-CAstore`, the first two in their default
    /// forms unless told not to. A default that does not load adds
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`StoreError`] for a `-CAfile` that holds neither a certificate nor
    /// a CRL and a `-CAstore` file that does not open; the caller says so
    /// in its command's words.
    pub fn load(&self) -> Result<TrustStore, StoreError<'a>> {
        let mut store = TrustStore::new();
        for crls in &self.crls {
            let _ = store.add_crl_file_contents(crls);
        }
        if let Some(trusted) = &self.trusted {
            for contents in trusted {
                let _ = store.add_ca_file_contents(contents);
            }
            return Ok(store);
        }
        match self.ca_file {
            Some(name) => {
                // The file loads when it holds a certificate or a CRL,
                // which a store of its own counts.
                let bytes = std::fs::read(opts::path(name)).unwrap_or_default();
                let mut probe = TrustStore::new();
                let certificates = probe.add_ca_file_contents(&bytes).unwrap_or(0);
                if certificates + probe.crls().count() == 0 {
                    return Err(StoreError::CaFile(name));
                }
                let _ = store.add_ca_file_contents(&bytes);
            }
            None if !self.no_ca_file => {
                if let Some(bytes) = default_file().and_then(|path| std::fs::read(path).ok()) {
                    let _ = store.add_ca_file_contents(&bytes);
                }
            }
            None => {}
        }
        match self.ca_path {
            Some(name) => {
                let _ = store.add_ca_path(opts::path(name));
            }
            None if !self.no_ca_path => {
                for dir in default_dirs() {
                    let _ = store.add_ca_path(dir);
                }
            }
            None => {}
        }
        if let Some(name) = self.ca_store {
            let path = store_path(name);
            if path.is_dir() {
                let _ = store.add_ca_path(&path);
            } else {
                let Ok(bytes) = std::fs::read(&path) else {
                    return Err(StoreError::CaStore(name));
                };
                let _ = store.add_ca_file_contents(&bytes);
            }
        }
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::{VALIDATION, join, named_purpose, store_path, time_at};
    use crate::opts::Entry;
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

    #[test]
    fn joined_tables_keep_every_entry_in_order() {
        const HEAD: [Entry; 1] = [Entry::Section("General options")];
        const ALL: [Entry; 26] = join(&[&HEAD, &VALIDATION]);
        let names: Vec<String> = ALL
            .iter()
            .map(|entry| match entry {
                Entry::Section(title) => (*title).to_string(),
                Entry::Opt(opt) => opt.name.to_string(),
                Entry::Param(name, _) => (*name).to_string(),
                Entry::Note(text) => (*text).to_string(),
            })
            .collect();
        assert_eq!(names.first().map(String::as_str), Some("General options"));
        assert_eq!(names.get(1).map(String::as_str), Some("policy"));
        assert_eq!(names.last().map(String::as_str), Some("no_check_time"));
    }
}
