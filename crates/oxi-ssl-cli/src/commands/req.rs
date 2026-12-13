//! `req`: make and read certificate requests (PKCS #10), and make
//! self-signed and CA-signed certificates (openssl-req(1)), as OpenSSL
//! 4.1.1 does.
//!
//! The command reads its options, each checked where it stands, then the
//! passphrases, the configuration file and its `req` section, the
//! extension sections it will build from, the key, a new key when it makes
//! one (written to `-keyout` before anything else is made), and the
//! request to read when it makes none. It then makes the request, from
//! `-subj` or the `distinguished_name` section, prompting on stdin unless
//! the section says `prompt = no`, or the certificate under `-x509` and
//! `-CA`, checks the request's signature under `-verify`, and prints what
//! the printing options ask before the request or certificate itself
//! (docs/research/cli-req.md has the order and every message).

use zeroize::Zeroizing;

use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::pkcs::{PrivateKey, PublicKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::{NameContext, NameOptions};
use oxi_ssl::x509::{
    Certificate, CertificateBuilder, CertificateRequest, CertificateRequestBuilder, CopyExtensions,
    Extension, Name, SerialNumber, Validity, date_time_from_unix,
};

use super::params::Providers;
use super::random::RandomState;
use super::usage_error;
use super::x509 as shared;
use crate::Io;
use crate::certtext::{self, CertOpt, DateFormat, TextOptions};
use crate::config::{Config, ConfigError};
use crate::dn::{self, Note, StringMask, Strings};
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{self, Access, KeySource};
use crate::keys::pass::{self, Passphrase};
use crate::opts::{self, FileFormat, ParseError, Token};
use crate::x509v3::{self, Build, Signer};

mod ciphers;
mod name;
mod newkey;
mod spec;

pub(super) use spec::SPEC;

/// Why the command stopped, with what it printed already.
struct Stop(u8);

/// A command line, read.
#[derive(Default)]
struct Request<'a> {
    /// The providers loaded and the last `-propquery`.
    providers: Providers,
    /// Whether no algorithm of the default provider can be fetched, so
    /// that no signature is checked: it is not loaded, or the last
    /// `-propquery` matches none of them.
    no_algorithms: bool,
    /// How key files read: the last `-propquery` may match no decoder,
    /// and the base provider alone reads few keys.
    codecs: KeyCodecs,
    cipher: Option<&'a [u8]>,
    input: Option<&'a [u8]>,
    inform: Option<FileFormat>,
    verify: bool,
    new: bool,
    config: Option<&'a [u8]>,
    section: Option<&'a [u8]>,
    utf8: bool,
    names: Option<NameOptions>,
    reqopt: CertOpt,
    text: bool,
    x509: bool,
    x509v1: bool,
    ca: Option<&'a [u8]>,
    ca_key: Option<&'a [u8]>,
    subj: Option<&'a [u8]>,
    subject: bool,
    not_before: Option<&'a [u8]>,
    not_after: Option<&'a [u8]>,
    days: Option<i64>,
    set_serial: Option<&'a [u8]>,
    copy_extensions: Option<CopyExtensions>,
    /// Whether `-copy_extensions` was given, `none` included.
    copy_given: bool,
    extensions: Option<&'a [u8]>,
    /// Each `-addext`, as given.
    addext: Vec<&'a [u8]>,
    precert: bool,
    key: Option<&'a [u8]>,
    keyform: Option<FileFormat>,
    pubkey: bool,
    keyout: Option<&'a [u8]>,
    passin: Option<&'a [u8]>,
    passout: Option<&'a [u8]>,
    newkey: Option<&'a [u8]>,
    pkeyopts: Vec<&'a [u8]>,
    sigopts: Vec<&'a [u8]>,
    /// The first `-vfyopt`. oxi-ssl's verifiers take no signature
    /// parameters, so every one is refused, as 4.1.1 refuses every name
    /// but the SM2 identifiers (docs/research/cli-req.md).
    vfyopt: Option<&'a [u8]>,
    digest: Option<&'a [u8]>,
    out: Option<&'a [u8]>,
    outform_der: bool,
    batch: bool,
    verbose: bool,
    noenc: bool,
    noout: bool,
    newhdr: bool,
    modulus: bool,
}

impl Request<'_> {
    /// Whether a certificate is made: `-x509`, `-x509v1` or `-CA`.
    fn makes_certificate(&self) -> bool {
        self.x509 || self.x509v1 || self.ca.is_some()
    }

    /// Whether a new request is made rather than one read: `-new`,
    /// `-newkey`, `-precert`, or a certificate with no `-in`.
    fn makes_request(&self) -> bool {
        self.new
            || self.newkey.is_some()
            || self.precert
            || (self.makes_certificate() && self.input.is_none())
    }
}

/// The `req` section's settings and the sections it names.
struct Settings {
    config: Config,
    section: Vec<u8>,
    strings: Strings,
    /// The extension section to build, when there is one.
    extensions: Option<Vec<u8>>,
    /// The `-addext` lines as a configuration of their own, in its default
    /// section.
    addext: Option<Config>,
}

/// Runs `req`. `-writerand` is written as it ends, however it ends.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match run_checked(args, &mut random, io) {
        Ok(code) | Err(Stop(code)) => code,
    };
    random.finish(code, io)
}

fn run_checked(args: &[Vec<u8>], random: &mut RandomState, io: &mut Io<'_>) -> Result<u8, Stop> {
    let request = parse(args, random, io)?;
    if !request.makes_certificate() {
        for (given, option) in [
            (request.days.is_some(), "days"),
            (request.not_before.is_some(), "not_before"),
            (request.not_after.is_some(), "not_after"),
        ] {
            if given {
                say!(
                    io.stderr,
                    "Warning: Ignoring -",
                    option,
                    " without -x509; not generating a certificate"
                );
            }
        }
    }
    let passphrases = pass::fetch(
        "req",
        request.passin,
        request.passout,
        pass::PASSWORDS_FAILURE,
        io,
    )
    .map_err(|_| Stop(1))?;
    let settings = settings(&request, io)?;
    let from_config =
        |name: &[u8]| config_value(&settings, name).map(|value| Zeroizing::new(value.to_vec()));
    let passin: Option<Passphrase> = passphrases.input.or_else(|| from_config(b"input_password"));
    let passout: Option<Passphrase> = passphrases
        .output
        .or_else(|| from_config(b"output_password"));
    let passin = passin.as_deref().map(Vec::as_slice);
    let passout = passout.as_deref().map(Vec::as_slice);
    // The digest named on the command line is fetched once the
    // configuration is read, under the last -propquery.
    let digest = match request.digest {
        Some(name) if request.no_algorithms || matches!(Chosen::named(name), Chosen::Unknown) => {
            return Err(Stop(usage_error(
                "req",
                &SPEC,
                &ParseError::UnknownDigest(name.to_vec()),
                io,
            )));
        }
        Some(name) => Chosen::named(name),
        None => match config_value(&settings, b"default_md") {
            Some(name) if name != b"default" => Chosen::named(name),
            _ => Chosen::Default,
        },
    };
    let codecs = request.codecs.clone();
    let mut key = match request.key {
        Some(path) => Some(load_private(
            path,
            request.keyform,
            passin,
            None,
            &codecs,
            io,
        )?),
        None => None,
    };
    if key.is_some() && request.newkey.is_some() {
        say!(
            io.stderr,
            "Warning: Not generating key via given -newkey option since -key is given"
        );
    }
    // `encrypt_rsa_key` wins over `encrypt_key` wherever each is set: the
    // oracle looks the old name up first, in the section and then the
    // default section, and the new one only when the old is absent.
    let encrypt = !request.noenc
        && config_value(&settings, b"encrypt_rsa_key")
            .or_else(|| config_value(&settings, b"encrypt_key"))
            != Some(b"no");
    let mut key_file = None;
    if request.makes_request() && key.is_none() {
        let made = newkey::generate(&request, &settings, &codecs, io)?;
        key_file = newkey::write(&request, &settings, &made, encrypt, passout, &codecs, io)?;
        key = Some(made);
    } else if let Some(key) = key.as_ref()
        && request.keyout.is_some()
    {
        key_file = newkey::write(&request, &settings, key, encrypt, passout, &codecs, io)?;
    }
    if key.is_some() && !request.makes_request() {
        say!(
            io.stderr,
            "Warning: Not placing -key in cert or request since request is used"
        );
    }
    if request.input.is_some() && (request.new || request.newkey.is_some() || request.precert) {
        say!(
            io.stderr,
            "Warning: Ignoring -in option since -new or -newkey or -precert is given"
        );
    }
    if request.ca_key.is_some() && request.ca.is_none() {
        say!(
            io.stderr,
            "Warning: Ignoring -CAkey option since no -CA option is given"
        );
    }
    if request.precert && !request.makes_certificate() {
        say!(
            io.stderr,
            "Warning: Ignoring -precert flag since no cert is produced"
        );
    }
    let mut csr = if request.makes_request() {
        None
    } else {
        Some(load_request(&request, io)?)
    };
    if request.makes_certificate() && key.is_none() && request.ca.is_none() {
        say!(
            io.stderr,
            "Must provide a signature key using -key or provide -CA / -CAkey"
        );
        return Err(Stop(1));
    }
    let mut certificate = None;
    let mut made_order: Vec<oxi_ssl::asn1::ObjectIdentifier> = Vec::new();
    if request.makes_request() {
        let Some(key) = key.as_ref() else {
            return Err(Stop(1));
        };
        let (subject, attributes) = name::subject_and_attributes(&request, &settings, io)?;
        made_order = attributes.iter().map(|a| a.oid().clone()).collect();
        if request.makes_certificate() {
            certificate = Some(issue(
                &request,
                &settings,
                Issue {
                    issuer: subject.clone(),
                    subject,
                    public: key.public_key(),
                    signer: key,
                    csr: None,
                    digest,
                },
                passin,
                &codecs,
                io,
            )?);
        } else {
            csr = Some(make_request(
                &request, &settings, subject, attributes, key, digest, io,
            )?);
        }
    } else if let Some(read) = csr.as_mut() {
        // A certificate made from the request names the request's own
        // subject as its issuer, even when -subj replaces the subject.
        let original = read.subject().clone();
        if let Some(text) = request.subj {
            let subject = parse_subject(text, settings.strings, io)?;
            *read = with_subject(read, &subject).ok_or(Stop(1))?;
        }
        if request.makes_certificate() {
            let signer = match key.as_ref() {
                Some(key) => key,
                None if request.ca.is_some() => {
                    // The CA's key signs; the request's goes in.
                    &load_ca_key(&request, passin, &codecs, io)?
                }
                None => return Err(Stop(1)),
            };
            let public = read.public_key().map_err(|_| Stop(1))?;
            certificate = Some(issue(
                &request,
                &settings,
                Issue {
                    subject: read.subject().clone(),
                    issuer: original,
                    public,
                    signer,
                    csr: Some(read),
                    digest,
                },
                passin,
                &codecs,
                io,
            )?);
        }
    }
    if request.verify {
        if let Some(vfyopt) = request.vfyopt {
            say!(io.stderr, "parameter error \"", vfyopt, "\"");
            return Err(Stop(1));
        }
        let verified = match (&csr, &certificate) {
            (Some(csr), None) => verify(csr, key.as_ref()),
            (Some(csr), Some(_)) if !request.makes_request() => verify(csr, key.as_ref()),
            _ => Verified::Error,
        };
        // Without the default provider's algorithms no signature checks,
        // and the base provider alone loads no key to check one with.
        let verified = match verified {
            _ if request.codecs.base_alone() => Verified::Error,
            Verified::Ok if request.no_algorithms => Verified::Failed,
            verified => verified,
        };
        match verified {
            Verified::Ok => say!(io.stdout, "Certificate request self-signature verify OK"),
            Verified::Failed => {
                say!(
                    io.stderr,
                    "Certificate request self-signature verify failure"
                );
                return Err(Stop(1));
            }
            Verified::Error => return Err(Stop(1)),
        }
    }
    let made = match (&certificate, &csr) {
        (Some(certificate), _) => Made::Certificate(certificate),
        (None, Some(csr)) => Made::Request(csr),
        (None, None) => return Err(Stop(1)),
    };
    write_out(&request, &made, &made_order, key_file.as_deref(), io)
}

/// What the command made or read, to print and write.
enum Made<'a> {
    Request(&'a CertificateRequest),
    Certificate(&'a Certificate),
}

/// Opens the output, which a failure before leaves unmade, then prints
/// `-pubkey`, `-text`, `-subject` and `-modulus` in that order, and the
/// request or certificate unless `-noout`. Attributes of a request just
/// made print in the order they were made in. An output named exactly as
/// the key file just written, `key_file`, goes after the key, as the
/// oracle writes both to one file when the two names are the same string.
fn write_out(
    request: &Request<'_>,
    made: &Made<'_>,
    made_order: &[oxi_ssl::asn1::ObjectIdentifier],
    key_file: Option<&[u8]>,
    io: &mut Io<'_>,
) -> Result<u8, Stop> {
    let after_key = match request.out {
        Some(out) if key_file == Some(out) => std::fs::OpenOptions::new()
            .append(true)
            .open(opts::path(out))
            .ok()
            .map(|file| file::Output::File(file, out)),
        _ => None,
    };
    let mut output = match after_key {
        Some(output) => output,
        None => file::create_output(request.out, Access::Public, None, io).map_err(|_| Stop(1))?,
    };
    let mut out = Vec::new();
    let (spki, subject) = match made {
        Made::Certificate(certificate) => {
            (certificate.subject_public_key_info(), certificate.subject())
        }
        Made::Request(csr) => (csr.subject_public_key_info(), csr.subject()),
    };
    if request.pubkey {
        if request.codecs.base_alone() {
            say!(io.stderr, "Error getting public key");
            return Err(Stop(1));
        }
        out.extend_from_slice(oxi_ssl::pem::encode("PUBLIC KEY", spki).as_bytes());
    }
    let flags = request
        .names
        .as_ref()
        .map_or_else(|| NameOptions::new().flags(), NameOptions::flags);
    if request.text {
        let options = TextOptions {
            names: flags,
            dates: DateFormat::Rfc822,
            certopt: request.reqopt,
            aux: None,
            keys: !request.codecs.base_alone(),
        };
        match made {
            Made::Certificate(certificate) => {
                out.extend(certtext::certificate(certificate, &options));
            }
            Made::Request(csr) => {
                let mut listed = csr.attributes().to_vec();
                listed.sort_by_key(|attribute| {
                    made_order
                        .iter()
                        .position(|oid| oid == attribute.oid())
                        .unwrap_or(usize::MAX)
                });
                out.extend(certtext::request_listing(csr, &listed, &options));
            }
        }
    }
    if request.subject {
        out.extend_from_slice(b"subject=");
        if flags.is_multiline() {
            out.push(b'\n');
        }
        out.extend(subject.print(flags, NameContext::Field));
        out.push(b'\n');
    }
    if request.modulus {
        out.extend_from_slice(b"Modulus=");
        match PublicKey::from_der(spki) {
            Ok(PublicKey::Rsa(key) | PublicKey::RsaPss { key, .. }) => {
                let hex: String = key.n().iter().map(|byte| format!("{byte:02X}")).collect();
                out.extend_from_slice(hex.trim_start_matches('0').as_bytes());
            }
            _ => out.extend_from_slice(b"Wrong Algorithm type"),
        }
        out.push(b'\n');
    }
    if !request.noout {
        let (der, label) = match made {
            Made::Certificate(certificate) => (certificate.to_der(), "CERTIFICATE"),
            Made::Request(csr) if request.newhdr => (csr.to_der(), "NEW CERTIFICATE REQUEST"),
            Made::Request(csr) => (csr.to_der(), "CERTIFICATE REQUEST"),
        };
        if request.outform_der {
            out.extend_from_slice(der);
        } else {
            out.extend_from_slice(oxi_ssl::pem::encode(label, der).as_bytes());
        }
    }
    if let Err(error) = output.write_all(&out, io.stdout) {
        return Err(Stop(output.failed("req", &error, io.stderr)));
    }
    Ok(0)
}

fn parse<'a>(
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<Request<'a>, Stop> {
    let mut request = Request::default();
    let usage = |error: &ParseError, io: &mut Io<'_>| Stop(usage_error("req", &SPEC, error, io));
    let mut parser = SPEC.parser(args);
    let mut unlisted: Option<&[u8]> = None;
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value.unwrap_or_default()),
            Ok(Token::Unlisted(name)) => {
                if let Some(first) = unlisted {
                    let error = ParseError::MultipleDigests(first.to_vec(), name.to_vec());
                    return Err(usage(&error, io));
                }
                unlisted = Some(name);
                continue;
            }
            Err(error) => return Err(usage(&error, io)),
        };
        if random.take(name, Some(value)) {
            continue;
        }
        option(&mut request, name, value, io)?;
    }
    if let Some(extra) = parser.params().first() {
        let error = match unlisted {
            Some(digest) => ParseError::ExtraUnknown(digest.to_vec(), extra.to_vec()),
            None => ParseError::Extra(extra.to_vec()),
        };
        return Err(usage(&error, io));
    }
    // The oracle opens the -rand files before anything else it checks.
    random.load(io).map_err(Stop)?;
    request.digest = unlisted;
    request.no_algorithms = !request.providers.fetch();
    request.codecs.providers(&request.providers);
    Ok(request)
}

/// Acts on one option where it stands.
fn option<'a>(
    request: &mut Request<'a>,
    name: &str,
    value: &'a [u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let text = std::str::from_utf8(value).ok();
    let format = || FileFormat::parse(value).ok();
    let hint = |io: &mut Io<'_>| {
        say!(io.stderr, "req: Use -help for summary.");
        Stop(1)
    };
    if request
        .providers
        .take("req", name, value, io)
        .map_err(Stop)?
    {
        if name == "propquery" {
            request.codecs.propquery(value);
        }
        return Ok(());
    }
    match name {
        "cipher" => {
            if !ciphers::takes(value) {
                say!(io.stderr, "Unknown cipher: ", value);
                return Err(hint(io));
            }
            request.cipher = Some(value);
        }
        "in" => request.input = Some(value),
        "inform" => request.inform = format(),
        "verify" => request.verify = true,
        "new" => request.new = true,
        "config" => request.config = Some(value),
        "section" => request.section = Some(value),
        "utf8" => request.utf8 = true,
        "nameopt" => {
            let names = request.names.get_or_insert_with(NameOptions::new);
            if text.and_then(|text| names.push(text).ok()).is_none() {
                return Err(hint(io));
            }
        }
        "reqopt" => {
            if text.is_none_or(|text| request.reqopt.apply(text).is_err()) {
                return Err(hint(io));
            }
        }
        "text" => request.text = true,
        "x509" => request.x509 = true,
        "x509v1" => request.x509v1 = true,
        "CA" => request.ca = Some(value),
        "CAkey" => request.ca_key = Some(value),
        "subj" => request.subj = Some(value),
        "subject" => request.subject = true,
        "not_before" => request.not_before = Some(value),
        "not_after" => request.not_after = Some(value),
        "days" => request.days = Some(opts::integer(value).unwrap_or(0)),
        "set_serial" => {
            if request.set_serial.is_some() {
                say!(io.stderr, "Serial number supplied twice");
                return Err(hint(io));
            }
            if shared::serial_value(value).is_none() {
                return Err(hint(io));
            }
            request.set_serial = Some(value);
        }
        "copy_extensions" => {
            request.copy_given = true;
            request.copy_extensions = match value {
                b"none" => None,
                b"copy" | b"copyall" => Some(CopyExtensions::Copy),
                _ => {
                    say!(io.stderr, "Invalid extension copy option: \"", value, "\"");
                    return Err(Stop(1));
                }
            };
        }
        "extensions" | "reqexts" => request.extensions = Some(value),
        "addext" => {
            let Some(equals) = value.iter().position(|&byte| byte == b'=') else {
                say!(io.stderr, "Parse error on -addext: missing '='");
                return Err(Stop(1));
            };
            let key = trim(&value[..equals]);
            if key.is_empty() {
                say!(io.stderr, "Parse error on -addext: missing key");
                return Err(Stop(1));
            }
            if request
                .addext
                .iter()
                .any(|line| addext_key(line) == Some(key))
            {
                say!(io.stderr, "Duplicate extension name: ", key);
                return Err(Stop(1));
            }
            request.addext.push(value);
        }
        "precert" => request.precert = true,
        "key" => request.key = Some(value),
        "keyform" => request.keyform = format(),
        "pubkey" => request.pubkey = true,
        "keyout" => request.keyout = Some(value),
        "passin" => request.passin = Some(value),
        "passout" => request.passout = Some(value),
        "newkey" => request.newkey = Some(value),
        "pkeyopt" => request.pkeyopts.push(value),
        "sigopt" => request.sigopts.push(value),
        "vfyopt" => {
            request.vfyopt.get_or_insert(value);
        }
        "out" => request.out = Some(value),
        "outform" => request.outform_der = format() == Some(FileFormat::Der),
        "batch" => request.batch = true,
        "verbose" => request.verbose = true,
        "quiet" => request.verbose = false,
        "noenc" | "nodes" => request.noenc = true,
        "noout" => request.noout = true,
        "newhdr" => request.newhdr = true,
        "modulus" => request.modulus = true,
        // -multivalue-rdn changes nothing oxi-ssl does.
        _ => {}
    }
    Ok(())
}

/// The key of an `-addext` line: the text before its `=`, trimmed.
fn addext_key(line: &[u8]) -> Option<&[u8]> {
    let equals = line.iter().position(|&byte| byte == b'=')?;
    Some(trim(&line[..equals]))
}

fn trim(text: &[u8]) -> &[u8] {
    let space = |byte: &u8| byte.is_ascii_whitespace();
    let start = text.iter().position(|b| !space(b)).unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|b| !space(b))
        .map_or(start, |e| e + 1);
    &text[start..end.max(start)]
}

/// The digest to sign with: the key's default, or one `-digest` or
/// `default_md` names, which may name none the oracle can fetch.
#[derive(Clone, Copy)]
enum Chosen {
    Default,
    Named(Digest),
    Unknown,
}

impl Chosen {
    fn named(name: &[u8]) -> Self {
        std::str::from_utf8(name)
            .ok()
            .and_then(Digest::from_name)
            .map_or(Self::Unknown, Self::Named)
    }
}

/// A setting of the `req` section, or of the default section.
fn config_value<'s>(settings: &'s Settings, name: &[u8]) -> Option<&'s [u8]> {
    settings.config.value(&settings.section, name)
}

/// The configuration file, the `-addext` lines, and the extension
/// sections, checked as the oracle checks them before any key is read.
fn settings(request: &Request<'_>, io: &mut Io<'_>) -> Result<Settings, Stop> {
    let path: Option<Vec<u8>> = match request.config {
        Some(path) => Some(path.to_vec()),
        None => std::env::var_os("OPENSSL_CONF").map(|value| value.into_encoded_bytes()),
    };
    let config = match &path {
        Some(path) => {
            if request.verbose {
                say!(io.stderr, "Using configuration from ", path);
            }
            match Config::load(&opts::path(path)) {
                Ok(config) => config,
                Err(ConfigError::Open(error)) => {
                    say!(
                        io.stderr,
                        "Can't open \"",
                        path,
                        "\" for reading, ",
                        super::strerror(&error)
                    );
                    return Err(Stop(1));
                }
                Err(ConfigError::Syntax { line, .. }) => {
                    say!(
                        io.stderr,
                        "req: Error on line ",
                        line.to_string(),
                        " of config file \"",
                        path,
                        "\""
                    );
                    return Err(Stop(1));
                }
            }
        }
        None => Config::default(),
    };
    let section = request.section.unwrap_or(b"req").to_vec();
    let mut settings = Settings {
        config,
        section,
        strings: Strings::default(),
        extensions: None,
        addext: None,
    };
    if let Some(mask) = config_value(&settings, b"string_mask") {
        let Some(parsed) = StringMask::parse(mask) else {
            say!(io.stderr, "Invalid global string mask setting ", mask);
            return Err(Stop(1));
        };
        settings.strings.mask = parsed;
    }
    settings.strings.utf8 = request.utf8 || config_value(&settings, b"utf8") == Some(b"yes");
    if !request.addext.is_empty() {
        let mut text = Vec::new();
        for line in &request.addext {
            text.extend_from_slice(line);
            text.push(b'\n');
        }
        match Config::parse_with(&text, &crate::config::ProcessEnvironment) {
            Ok(config) => settings.addext = Some(config),
            Err(error) => {
                let line = match error {
                    ConfigError::Syntax { line, .. } => line,
                    ConfigError::Open(_) => 0,
                };
                say!(
                    io.stderr,
                    "req: Error on line ",
                    line.to_string(),
                    " of config input"
                );
                return Err(Stop(1));
            }
        }
    }
    let certificate = request.makes_certificate();
    let named = request.extensions.map(<[u8]>::to_vec).or_else(|| {
        let setting: &[u8] = if certificate {
            b"x509_extensions"
        } else {
            b"req_extensions"
        };
        config_value(&settings, setting).map(<[u8]>::to_vec)
    });
    if let Some(section) = &named
        && x509v3::build(&settings.config, section, Build::Check, Vec::new()).is_err()
    {
        let kind = if certificate { "x509" } else { "request" };
        say!(
            io.stderr,
            "Error checking ",
            kind,
            " extension section ",
            section
        );
        return Err(Stop(1));
    }
    settings.extensions = named;
    if let Some(addext) = &settings.addext
        && x509v3::build(
            addext,
            crate::config::DEFAULT_SECTION,
            Build::Check,
            Vec::new(),
        )
        .is_err()
    {
        say!(
            io.stderr,
            "Error checking x509 extensions defined via -addext"
        );
        return Err(Stop(1));
    }
    Ok(settings)
}

fn load_private(
    path: &[u8],
    format: Option<FileFormat>,
    passphrase: Option<&[u8]>,
    description: Option<&'static str>,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<PrivateKey, Stop> {
    let source = KeySource {
        path: Some(path),
        format,
        description,
        passphrase,
    };
    source.private_key(codecs, io).map_err(|_| Stop(1))
}

/// The CA's private key: `-CAkey`, or the key in the `-CA` file.
fn load_ca_key(
    request: &Request<'_>,
    passin: Option<&[u8]>,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<PrivateKey, Stop> {
    let (path, description) = match (request.ca_key, request.ca) {
        (Some(path), _) => (path, "issuer private key from -CAkey arg"),
        (None, Some(path)) => (path, "issuer private key from -CA arg"),
        (None, None) => return Err(Stop(1)),
    };
    load_private(path, None, passin, Some(description), codecs, io)
}

/// The CA certificate of `-CA`, which opened when its key was read.
fn load_ca(path: &[u8], io: &mut Io<'_>) -> Result<Certificate, Stop> {
    let bytes = std::fs::File::open(opts::path(path))
        .and_then(|file| file::read_input(file, 0))
        .unwrap_or_default();
    match shared::certificates_in(&bytes, None).into_iter().next() {
        Some(loaded) => Ok(loaded.certificate),
        None => {
            say!(
                io.stderr,
                "Could not find or decode certificate of issuer cert from -CA arg from ",
                path
            );
            Err(Stop(1))
        }
    }
}

/// The request of `-in`, or stdin, its self-signature checked as the
/// oracle checks it when it loads one.
fn load_request(request: &Request<'_>, io: &mut Io<'_>) -> Result<CertificateRequest, Stop> {
    let name = request.input.unwrap_or(b"(null)");
    let unable = |io: &mut Io<'_>| {
        if request.inform.is_some() {
            say!(io.stderr, "Unable to load X509 request");
        } else {
            say!(
                io.stderr,
                "error: unable to load X509 request from file '",
                name,
                "'"
            );
        }
        Stop(1)
    };
    let bytes = match request.input {
        Some(path) if path != b"-" => {
            match std::fs::File::open(opts::path(path)).and_then(|file| file::read_input(file, 0)) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::IsADirectory => {
                    return Err(unable(io));
                }
                Err(error) => {
                    say!(
                        io.stderr,
                        "Can't open \"",
                        path,
                        "\" for reading, ",
                        super::strerror(&error)
                    );
                    return Err(unable(io));
                }
            }
        }
        _ => file::read_input(&mut io.stdin, 0).unwrap_or_default(),
    };
    let pem = bytes.windows(11).any(|window| window == b"-----BEGIN ");
    let parsed = match request.inform {
        Some(FileFormat::Der) => CertificateRequest::from_der(&bytes),
        Some(_) => CertificateRequest::from_pem(&bytes),
        None if pem => CertificateRequest::from_pem(&bytes),
        None => CertificateRequest::from_der(&bytes),
    };
    let csr = parsed.map_err(|_| unable(io))?;
    if let Some(vfyopt) = request.vfyopt {
        say!(io.stderr, "parameter error \"", vfyopt, "\"");
        say!(
            io.stderr,
            "Warning: error while verifying CSR self-signature"
        );
        return Ok(csr);
    }
    // The base provider alone loads no public key to check the signature
    // with.
    if request.codecs.base_alone() {
        say!(
            io.stderr,
            "Warning: error while verifying CSR self-signature"
        );
        return Ok(csr);
    }
    // Without the default provider's algorithms the signature checks as
    // one that does not match.
    let checked = if request.no_algorithms {
        Err(oxi_ssl::x509::Error::InvalidSignature)
    } else {
        csr.verify_self_signature()
    };
    match checked {
        Ok(()) => {}
        Err(oxi_ssl::x509::Error::InvalidSignature) => say!(
            io.stderr,
            "Warning: CSR self-signature does not match the contents"
        ),
        // A key or algorithm the signature cannot be checked with.
        Err(_) => say!(
            io.stderr,
            "Warning: error while verifying CSR self-signature"
        ),
    }
    Ok(csr)
}

/// How a request's self-signature checked out.
enum Verified {
    Ok,
    /// The signature does not match.
    Failed,
    /// It could not be checked: a key of another type, or no signature.
    Error,
}

/// Checks the request's signature with `-key`'s public key when one was
/// given, else with its own.
fn verify(csr: &CertificateRequest, key: Option<&PrivateKey>) -> Verified {
    let own = match csr.public_key() {
        Ok(own) => own,
        Err(_) => return Verified::Error,
    };
    let public = key.map_or_else(|| own.clone(), PrivateKey::public_key);
    let fits = csr
        .signature_algorithm()
        .algorithm()
        .is_some_and(|algorithm| algorithm.accepts_key(public.algorithm()));
    if !fits {
        return Verified::Error;
    }
    if public == own && csr.verify_self_signature().is_ok() {
        Verified::Ok
    } else {
        Verified::Failed
    }
}

/// `-subj` read under the string settings, or the oracle's message.
fn parse_subject(text: &[u8], strings: Strings, io: &mut Io<'_>) -> Result<Name, Stop> {
    match dn::parse_name_with(text, "subject", strings) {
        Ok((name, notes)) => {
            for note in notes {
                match note {
                    Note::Warning(line) => say!(io.stderr, "req warning: ", line),
                    Note::Hint(line) => say!(io.stderr, "req hint: ", line),
                }
            }
            Ok(name)
        }
        Err(line) => {
            say!(io.stderr, "req: ", line);
            Err(Stop(1))
        }
    }
}

/// The request read, with its subject replaced and its signature kept, as
/// the oracle writes it: the signature no longer matches.
fn with_subject(csr: &CertificateRequest, subject: &Name) -> Option<CertificateRequest> {
    use oxi_ssl::asn1::{Reader, Writer};
    let mut outer = Reader::new(csr.to_der()).read_sequence().ok()?;
    let info = outer.read_element().ok()?;
    let algorithm = outer.read_element().ok()?;
    let signature = outer.read_element().ok()?;
    let mut fields = Reader::new(csr.info_der()).read_sequence().ok()?;
    let version = fields.read_element().ok()?;
    fields.read_element().ok()?;
    let mut rest = Vec::new();
    while !fields.is_empty() {
        rest.push(fields.read_element().ok()?);
    }
    let _ = info;
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.sequence(|w| {
            w.element(version.tag(), version.contents());
            subject.encode(w);
            for element in &rest {
                w.element(element.tag(), element.contents());
            }
        });
        w.element(algorithm.tag(), algorithm.contents());
        w.element(signature.tag(), signature.contents());
    });
    CertificateRequest::from_der(&writer.into_vec()).ok()
}

/// Builds the extension section's lines and then `-addext`'s for
/// `context`, onto `built`, the request's extensions under
/// `-copy_extensions`: each line replaces or removes what came before it.
fn extensions(
    request: &Request<'_>,
    settings: &Settings,
    context: &mut x509v3::Context,
    mut built: Vec<Extension>,
    io: &mut Io<'_>,
) -> Result<Vec<Extension>, Stop> {
    let kind = if request.makes_certificate() {
        "x509"
    } else {
        "request"
    };
    if let Some(section) = &settings.extensions {
        built =
            x509v3::build(&settings.config, section, Build::Add(context), built).map_err(|_| {
                say!(
                    io.stderr,
                    "Error adding ",
                    kind,
                    " extensions from section ",
                    section
                );
                Stop(1)
            })?;
    }
    if let Some(addext) = &settings.addext {
        let section = crate::config::DEFAULT_SECTION;
        built = x509v3::build(addext, section, Build::Add(context), built).map_err(|_| {
            say!(
                io.stderr,
                "Error adding ",
                kind,
                " extensions defined via -addext"
            );
            Stop(1)
        })?;
    }
    Ok(built)
}

/// The new request: the subject, the attributes, the extensions, signed by
/// `key`.
fn make_request(
    request: &Request<'_>,
    settings: &Settings,
    subject: Name,
    attributes: Vec<oxi_ssl::x509::RequestAttribute>,
    key: &PrivateKey,
    digest: Chosen,
    io: &mut Io<'_>,
) -> Result<CertificateRequest, Stop> {
    let mut context = x509v3::Context {
        subject: subject.clone(),
        subject_key: key.public_key().to_der(),
        serial: Vec::new(),
        signer: Signer::Subject,
    };
    let built = extensions(request, settings, &mut context, Vec::new(), io)?;
    let mut builder = CertificateRequestBuilder::new(context.subject);
    for attribute in attributes {
        builder = builder.attribute(attribute);
    }
    if !built.is_empty() {
        builder = builder.extensions(built).map_err(|_| {
            say!(io.stderr, "Error making certificate request");
            Stop(1)
        })?;
    }
    let (algorithm, deterministic) = signing_algorithm(request, key, digest, io)?;
    let signed = if deterministic {
        builder.sign_deterministic(key, algorithm)
    } else {
        builder.sign(key, algorithm, &mut SystemRng)
    };
    signed.map_err(|error| {
        // The library refuses what RFC 2986 and RFC 5280 forbid, such as
        // an attribute of a type PKCS #9 does not give it or an
        // extension value its reader refuses; a key that cannot sign is
        // the oracle's silent failure.
        if !matches!(error, oxi_ssl::x509::Error::KeyMismatch) {
            say!(io.stderr, "Error making certificate request");
        }
        Stop(1)
    })
}

/// The signature algorithm, or the oracle's message for a `-sigopt` it
/// refuses.
fn signing_algorithm(
    request: &Request<'_>,
    key: &PrivateKey,
    digest: Chosen,
    io: &mut Io<'_>,
) -> Result<(oxi_ssl::x509::SignatureAlgorithm, bool), Stop> {
    use oxi_ssl::pkcs::KeyAlgorithm;
    // Without the default provider's algorithms no signature starts, and
    // the oracle prints only its error stack.
    if request.no_algorithms {
        return Err(Stop(1));
    }
    let hashless = matches!(
        key.algorithm(),
        KeyAlgorithm::Ed25519
            | KeyAlgorithm::Ed448
            | KeyAlgorithm::MlDsa(_)
            | KeyAlgorithm::SlhDsa(_)
    );
    let digest = match digest {
        Chosen::Default => None,
        Chosen::Named(digest) => Some(digest),
        Chosen::Unknown if hashless => None,
        Chosen::Unknown => return Err(Stop(1)),
    };
    shared::signature_algorithm(key, digest, &request.sigopts).map_err(|unsigned| {
        if let shared::Unsigned::Parameter(sigopt) = unsigned {
            say!(io.stderr, "parameter error \"", sigopt, "\"");
        }
        Stop(1)
    })
}

/// What a certificate is made from.
struct Issue<'r> {
    subject: Name,
    /// The issuer's name when there is no `-CA`.
    issuer: Name,
    public: PublicKey,
    /// The key that signs when there is no `-CA`.
    signer: &'r PrivateKey,
    csr: Option<&'r CertificateRequest>,
    digest: Chosen,
}

/// The certificate `-x509` or `-CA` makes.
fn issue(
    request: &Request<'_>,
    settings: &Settings,
    issue: Issue<'_>,
    passin: Option<&[u8]>,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<Certificate, Stop> {
    let (ca, ca_key) = match request.ca {
        Some(path) => {
            let key = load_ca_key(request, passin, codecs, io)?;
            let ca = load_ca(path, io)?;
            if ca.public_key().ok() != Some(key.public_key()) {
                say!(io.stderr, "Issuer CA certificate and key do not match");
                return Err(Stop(1));
            }
            if request.key.is_some() {
                say!(
                    io.stderr,
                    "Warning: Not using -key or -newkey for signing since -CA option is given"
                );
            }
            (Some(ca), Some(key))
        }
        None => (None, None),
    };
    let signer = ca_key.as_ref().unwrap_or(issue.signer);
    for (value, which) in [(request.not_before, "start"), (request.not_after, "end")] {
        if let Some(value) = value
            && shared::parse_time(value).is_none()
        {
            say!(
                io.stderr,
                which,
                " date is invalid, it should be \"today\" or have format [CC]YYMMDDHHMMSSZ"
            );
            return Err(Stop(1));
        }
    }
    let serial = match request.set_serial {
        Some(text) => {
            // RFC 5280 section 4.1.2.2: a serial number is positive and at
            // most 20 octets. The oracle writes zero, negative and longer
            // numbers too.
            let positive = shared::serial_value(text)
                .filter(|(negative, magnitude)| !negative && !magnitude.is_empty());
            let Some((_, magnitude)) = positive else {
                say!(io.stderr, "req: Serial number must be positive: ", text);
                return Err(Stop(1));
            };
            let Ok(serial) = SerialNumber::from_unsigned(&magnitude) else {
                say!(
                    io.stderr,
                    "req: Serial number must be at most 20 octets: ",
                    text
                );
                return Err(Stop(1));
            };
            serial
        }
        None => SerialNumber::generate(&mut SystemRng).map_err(|_| Stop(1))?,
    };
    let now = shared::now();
    let start = match request.not_before {
        Some(text) => shared::parse_time(text).ok_or(Stop(1))?,
        None => date_time_from_unix(now).map_err(|_| Stop(1))?,
    };
    let end = match request.not_after {
        Some(text) => shared::parse_time(text).ok_or(Stop(1))?,
        None => {
            let days = request.days.unwrap_or(30);
            date_time_from_unix(now.saturating_add(days.saturating_mul(86_400))).map_err(|_| {
                say!(io.stderr, "Error setting notAfter certificate field");
                Stop(1)
            })?
        }
    };
    if shared::unix_of(&end) < shared::unix_of(&start) {
        say!(io.stderr, "Error: end date before start date");
        return Err(Stop(1));
    }
    let validity = Validity::new(start, end);
    let issuer_name = match &ca {
        Some(ca) => ca.subject().clone(),
        None => issue.issuer.clone(),
    };
    let signer_key = signer.public_key();
    let signed_by = match &ca {
        Some(ca) => Signer::Issuer(x509v3::Issuer {
            issuer_name: ca.issuer().clone(),
            serial: ca.serial_number().as_bytes().to_vec(),
            key_id: shared::subject_key_id(ca),
            alt_names: shared::alt_names(ca),
        }),
        None if signer_key == issue.public => Signer::Subject,
        None => Signer::Key(signer_key.to_der()),
    };
    let mut context = x509v3::Context {
        subject: issue.subject.clone(),
        subject_key: issue.public.to_der(),
        serial: serial.as_bytes().to_vec(),
        signer: signed_by,
    };
    // The oracle copies the request's extensions first, so the
    // configuration's lines replace or remove them.
    let copied: Vec<Extension> = match (issue.csr, request.copy_extensions) {
        (Some(csr), Some(_)) => csr
            .requested_extensions()
            .map(|requested| requested.iter().cloned().collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    if request.input.is_some() && !request.copy_given {
        say!(
            io.stderr,
            "Warning: No -copy_extensions given; ignoring any extensions in the request"
        );
    }
    if ca.is_none() && issue.public != signer_key {
        say!(
            io.stderr,
            "Warning: Signature key and public key of cert do not match"
        );
    }
    let built = extensions(request, settings, &mut context, copied, io)?;
    let mut builder = CertificateBuilder::new(
        serial,
        issuer_name,
        validity,
        context.subject,
        &issue.public,
    );
    for extension in built {
        builder = builder.extension(extension);
    }
    if request.precert {
        let poison = Extension::new(
            "1.3.6.1.4.1.11129.2.4.3".parse().map_err(|_| Stop(1))?,
            true,
            vec![0x05, 0x00],
        )
        .map_err(|_| Stop(1))?;
        builder = builder.extension(poison);
    }
    let (algorithm, deterministic) = signing_algorithm(request, signer, issue.digest, io)?;
    let signed = if deterministic {
        builder.sign_deterministic(signer, algorithm)
    } else {
        builder.sign(signer, algorithm, &mut SystemRng)
    };
    signed.map_err(|_| {
        say!(io.stderr, "req: Error signing certificate");
        Stop(1)
    })
}

#[cfg(test)]
mod tests {
    use oxi_ssl::x509::Certificate;

    use crate::commands::testing::run;

    /// A corpus fixture, `folder` and `name` under rust/app-cases/files.
    fn file(folder: &str, name: &str) -> String {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rust")
            .join("app-cases")
            .join("files")
            .join(folder)
            .join(name)
            .display()
            .to_string()
    }

    fn now() -> i64 {
        super::shared::now()
    }

    /// A self-signed certificate `req -x509` makes with `extra`.
    fn certificate(extra: &[&str]) -> Certificate {
        let key = file("keys", "ED25519.pem");
        let mut args = vec!["req", "-x509", "-key", &key, "-subj", "/CN=t"];
        args.extend_from_slice(extra);
        let (code, out, err) = run(&args, b"");
        assert_eq!(code, 0, "{err}");
        Certificate::from_pem(out.as_bytes()).unwrap_or_else(|error| panic!("{error:?}: {out}"))
    }

    fn unix(time: &oxi_ssl::x509::Time) -> i64 {
        super::shared::unix_of(&time.date_time())
    }

    // The corpus cannot see the time, so the dates a certificate gets
    // without -not_before and -not_after are checked here.
    #[test]
    fn days_count_from_now_and_default_to_30() {
        for (days, extra) in [
            (30, vec!["-set_serial", "1"]),
            (10, vec!["-set_serial", "1", "-days", "10"]),
            (
                2,
                vec![
                    "-set_serial",
                    "1",
                    "-days",
                    "2",
                    "-not_before",
                    "20260101000000Z",
                ],
            ),
        ] {
            let before = now();
            let validity = *certificate(&extra).validity();
            let after = now();
            let end = unix(&validity.not_after);
            assert!(
                (before + days * 86_400..=after + days * 86_400).contains(&end),
                "{days} days: {end}"
            );
            if extra.contains(&"-not_before") {
                assert_eq!(unix(&validity.not_before), 1_767_225_600);
            } else {
                assert!((before..=after).contains(&unix(&validity.not_before)));
            }
        }
    }

    /// A fresh folder for a test's files.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-req-{name}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    // The oracle prints its error stack before these lines, so the corpus
    // holds them only as pending lines, which cli_req.rs runs live.
    #[test]
    fn an_input_format_changes_the_load_message() {
        let der = file("x509", "leaf.csr.der");
        let key = file("keys", "RSA.pem");
        assert_eq!(
            run(&["req", "-in", &der, "-inform", "PEM", "-noout"], b""),
            (1, String::new(), "Unable to load X509 request\n".into())
        );
        assert_eq!(
            run(&["req", "-in", &key, "-noout"], b""),
            (
                1,
                String::new(),
                format!("error: unable to load X509 request from file '{key}'\n")
            )
        );
    }

    #[test]
    fn ignored_options_are_warned_of_after_the_key_is_written() {
        let dir = scratch("ignored");
        let key = dir.join("k.pem").display().to_string();
        let csr = file("x509", "leaf.csr");
        let printed = run(
            &[
                "req", "-in", &csr, "-newkey", "ED25519", "-noenc", "-keyout", &key, "-subj",
                "/CN=n", "-noout", "-subject", "-CAkey", "x",
            ],
            b"",
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            printed,
            (
                0,
                "subject=CN=n\n".into(),
                "-----\nWarning: Ignoring -in option since -new or -newkey or -precert is given\n\
                 Warning: Ignoring -CAkey option since no -CA option is given\n"
                    .into()
            )
        );
    }

    #[test]
    fn an_empty_attribute_is_refused_without_prompts() {
        let dir = scratch("empty-attribute");
        let config = dir.join("e.cnf");
        let _ = std::fs::write(
            &config,
            "[req]\nprompt=no\ndistinguished_name=dn\nattributes=at\n[dn]\nCN=a\n[at]\nchallengePassword=\n",
        );
        let key = file("keys", "ED25519.pem");
        let config = config.display().to_string();
        let printed = run(
            &["req", "-new", "-key", &key, "-config", &config, "-noout"],
            b"",
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            printed,
            (
                1,
                String::new(),
                "Error making certificate request\n".into()
            )
        );
    }

    #[test]
    fn default_bits_sizes_a_new_rsa_key() {
        let dir = scratch("default-bits");
        let config = dir.join("d.cnf");
        let _ = std::fs::write(&config, "[req]\ndefault_bits=1024\n");
        let key = dir.join("k.pem").display().to_string();
        let config = config.display().to_string();
        let (code, _, err) = run(
            &[
                "req", "-newkey", "rsa", "-noenc", "-keyout", &key, "-subj", "/CN=b", "-config",
                &config, "-verbose", "-noout",
            ],
            b"",
        );
        let (_, text, _) = run(&["pkey", "-in", &key, "-noout", "-text"], b"");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("Generating rsa key with 1024 bits\n"), "{err}");
        assert!(
            text.starts_with("Private-Key: (1024 bit, 2 primes)"),
            "{text}"
        );
    }

    /// A request signed by keys/ED25519.pem with no attributes field at
    /// all, which RFC 2986 requires but readers take.
    const NO_ATTRIBUTES: &str = "30818f304302010030123110300e06035504030c0763726166746564302a300506032b6570032100dde3bccec7f3a66a1115f45d720f4dc135c3ae7c4e22dca38fdb1efd6a495ff8300506032b6570034100651823d23ce428fca1b411a49ca44fe23014f8bcbbdb1426b77cd0237046c03f825599194047e7b8ab78c7e6817bb2ff431fc6d82939ec61abf01355a1eebb02";

    #[test]
    fn a_missing_attributes_field_prints_no_none() {
        let dir = scratch("no-attributes");
        let path = dir.join("r.der");
        let der = crate::keys::hex_bytes(NO_ATTRIBUTES.as_bytes()).map(|bytes| bytes.to_vec());
        let _ = std::fs::write(&path, der.unwrap_or_default());
        let path = path.display().to_string();
        let printed = run(
            &[
                "req",
                "-in",
                &path,
                "-inform",
                "DER",
                "-text",
                "-noout",
                "-reqopt",
                "no_pubkey,no_sigdump",
                "-verify",
            ],
            b"",
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            printed,
            (
                0,
                "Certificate request self-signature verify OK\nCertificate Request:\n    Data:\n        \
                 Version: 1 (0x0)\n        Subject: CN=crafted\n        Attributes:\n            \
                 Requested Extensions:\n"
                    .into(),
                String::new()
            )
        );
    }

    #[test]
    fn a_value_may_be_empty_where_its_attribute_allows() {
        let dir = scratch("empty-title");
        let config = dir.join("e.cnf");
        let _ = std::fs::write(
            &config,
            "[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=a\ntitle=\n",
        );
        let key = file("keys", "ED25519.pem");
        let config = config.display().to_string();
        let printed = run(
            &[
                "req", "-new", "-key", &key, "-config", &config, "-noout", "-subject",
            ],
            b"",
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(printed, (0, "subject=CN=a, title=\n".into(), String::new()));
    }

    /// A request whose attribute 1.2.3.4 holds a PrintableString and an
    /// INTEGER, and 1.2.3.6 a NumericString, signed by keys/ED25519.pem.
    const ODD_ATTRIBUTES: &str = "3081af306302010030123110300e06035504030c0763726166746564302a300506032b6570032100dde3bccec7f3a66a1115f45d720f4dc135c3ae7c4e22dca38fdb1efd6a495ff8a01e300e06032a0304310713027072020101300c06032a030631051203313233300506032b657003410031a6a46c4e4888d020acc41c053372475f2507b8748e0a56cee5489cbce91280595edb45e1e20a81601601f3244b7d568cc952052ce0535c1a3dc3a622bf1502";

    // The oracle's text form of that request: each later value on a line
    // of its own, a value of a type it does not print said so.
    #[test]
    fn attribute_values_print_one_to_a_line() {
        let dir = scratch("odd-attributes");
        let path = dir.join("r.der");
        let der = crate::keys::hex_bytes(ODD_ATTRIBUTES.as_bytes()).map(|bytes| bytes.to_vec());
        let _ = std::fs::write(&path, der.unwrap_or_default());
        let path = path.display().to_string();
        let printed = run(
            &[
                "req",
                "-in",
                &path,
                "-inform",
                "DER",
                "-text",
                "-noout",
                "-reqopt",
                "no_pubkey,no_sigdump,no_header,no_version,no_subject",
            ],
            b"",
        );
        let _ = std::fs::remove_dir_all(&dir);
        let pad = " ".repeat(25);
        assert_eq!(
            printed.1,
            format!(
                "        Attributes:\n            1.2.3.4                  :pr\n{pad}:unable to print \
                 attribute\n            1.2.3.6                  :123\n            Requested \
                 Extensions:\n"
            )
        );
    }

    // -precert's poison is pending against the oracle, which leaves it
    // empty; the oracle prints the DER of NULL RFC 6962 gives it as NULL.
    #[test]
    fn the_poison_prints_null() {
        let key = file("keys", "ED25519.pem");
        let (code, out, err) = run(
            &[
                "req",
                "-precert",
                "-x509",
                "-key",
                &key,
                "-subj",
                "/CN=p",
                "-set_serial",
                "1",
                "-noout",
                "-text",
            ],
            b"",
        );
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("            CT Precertificate Poison: critical\n                NULL\n"),
            "{out}"
        );
    }

    /// The DER of the encryption scheme a PBES2 key file names:
    /// aes256-CBC (NIST CSOR, 2.16.840.1.101.3.4.1.42).
    const AES_256_CBC: [u8; 11] = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a,
    ];

    // The salt and IV are random, so the corpus cannot see which cipher a
    // new key is encrypted with: the oracle's default is AES-256-CBC.
    #[test]
    fn a_new_key_is_encrypted_with_aes_256_cbc() {
        let dir = scratch("cipher");
        let key = dir.join("k.pem").display().to_string();
        let (code, _, err) = run(
            &[
                "req",
                "-newkey",
                "ED25519",
                "-passout",
                "pass:abcd",
                "-keyout",
                &key,
                "-subj",
                "/CN=c",
                "-noout",
            ],
            b"",
        );
        let text = std::fs::read(&key).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, 0, "{err}");
        let der = oxi_ssl::pem::decode_all(&text)
            .ok()
            .and_then(|blocks| blocks.into_iter().next())
            .map(|block| (block.label().to_string(), block.contents().to_vec()));
        let Some((label, der)) = der else {
            panic!("no PEM block: {}", String::from_utf8_lossy(&text));
        };
        assert_eq!(label, "ENCRYPTED PRIVATE KEY");
        assert!(
            der.windows(AES_256_CBC.len()).any(|w| w == AES_256_CBC),
            "{der:02x?}"
        );
    }

    // Windows reads the oracle's stdin as text, so a CRLF answer ends
    // where an LF one does; elsewhere the CR is the answer's last byte.
    #[test]
    fn a_prompt_answer_ends_at_crlf_on_windows() {
        let dir = scratch("crlf");
        let config = dir.join("p.cnf");
        let _ = std::fs::write(
            &config,
            "[req]\ndistinguished_name=dn\n[dn]\nCN=Common Name\n",
        );
        let key = file("keys", "ED25519.pem");
        let config = config.display().to_string();
        let (code, out, err) = run(
            &[
                "req", "-new", "-key", &key, "-config", &config, "-noout", "-subject",
            ],
            b"a\r\n",
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, 0, "{err}");
        let expected = if cfg!(windows) {
            "subject=CN=a\n"
        } else {
            "subject=CN=a\\0D\n"
        };
        assert_eq!(out, expected);
    }

    // The oracle signs with these, so they are pending lines, whose
    // messages the corpus does not hold: each refusal names its option.
    #[test]
    fn a_sigopt_no_certificate_algorithm_names_is_refused_by_name() {
        for (key, sigopts, named) in [
            (
                "ML-DSA-44.pem",
                &["deterministic:1", "context-string:abc"][..],
                "context-string:abc",
            ),
            (
                "ED448.pem",
                &["context-string:abc"][..],
                "context-string:abc",
            ),
            (
                "ED25519.pem",
                &["instance:Ed25519ph"][..],
                "instance:Ed25519ph",
            ),
            (
                "SLH-DSA-SHA2-128f.pem",
                &["message-encoding:0", "deterministic:1"][..],
                "message-encoding:0",
            ),
        ] {
            let key = file("keys", key);
            let mut args = vec!["req", "-new", "-key", &key, "-subj", "/CN=a", "-noout"];
            for sigopt in sigopts {
                args.extend(["-sigopt", sigopt]);
            }
            let (code, out, err) = run(&args, b"");
            assert_eq!(
                (code, out, err),
                (1, String::new(), format!("parameter error \"{named}\"\n")),
                "{sigopts:?}"
            );
        }
        // A later option that asks for a listed signature again clears it.
        let key = file("keys", "ED448.pem");
        let (code, _, err) = run(
            &[
                "req",
                "-new",
                "-key",
                &key,
                "-subj",
                "/CN=a",
                "-noout",
                "-sigopt",
                "context-string:abc",
                "-sigopt",
                "context-string:",
            ],
            b"",
        );
        assert_eq!(code, 0, "{err}");
    }

    #[test]
    fn today_is_now() {
        let before = now();
        let validity = *certificate(&["-set_serial", "1", "-not_before", "today"]).validity();
        assert!((before..=now()).contains(&unix(&validity.not_before)));
    }

    // The corpus's rand normalizer cannot see a random serial either.
    #[test]
    fn a_serial_without_set_serial_is_random_and_positive() {
        let first = certificate(&[]).serial_number().clone();
        let second = certificate(&[]).serial_number().clone();
        assert!(first.is_positive() && second.is_positive());
        assert!(first.as_bytes().len() >= 15, "{:?}", first.as_bytes());
        assert_ne!(first, second);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_key_is_written_for_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("oxi-ssl-req-keyout-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let key = dir.join("k.pem").display().to_string();
        let (code, _, err) = run(
            &[
                "req", "-newkey", "ED25519", "-noenc", "-keyout", &key, "-subj", "/CN=k", "-noout",
            ],
            b"",
        );
        let mode = std::fs::metadata(&key).map(|meta| meta.permissions().mode() & 0o777);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((code, mode.ok()), (0, Some(0o600)), "{err}");
    }

    #[test]
    fn an_encrypted_new_key_opens_with_its_passphrase() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-req-enc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let key = dir.join("k.pem").display().to_string();
        let (code, out, err) = run(
            &[
                "req",
                "-newkey",
                "ML-DSA-44",
                "-passout",
                "pass:abcd",
                "-keyout",
                &key,
                "-subj",
                "/CN=e",
                "-pubkey",
                "-noout",
            ],
            b"",
        );
        assert_eq!(code, 0, "{err}");
        let text = std::fs::read_to_string(&key).unwrap_or_default();
        let (opened, public, _) = run(
            &["pkey", "-in", &key, "-passin", "pass:abcd", "-pubout"],
            b"",
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
            "{text}"
        );
        assert_eq!((opened, public), (0, out));
    }
}
