//! `x509`: display, convert and sign certificates, and edit their trust
//! settings (openssl-x509(1)), as OpenSSL 4.1.1 does.
//!
//! The command reads its options, then checks how they combine, loads the
//! extension file and checks its section, loads the keys, the CA and the
//! input, signs when a key or CA is given, prints what the printing options
//! ask in the order they were last given, runs the oracle's self-check
//! (trust settings and `-checkhost`, `-checkemail`, `-checkip`), and writes
//! the certificate (docs/research/cli-x509.md has the order and every
//! message).

use oxi_ssl::asn1::{BitString, DateTime, ObjectIdentifier, Reader, Tag, Writer};
use oxi_ssl::hash::{Algorithm as Digest, Hasher};
use oxi_ssl::pkcs::{PrivateKey, PublicKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::{NameContext, NameOptions, object_by_name, object_name};
use oxi_ssl::x509::{
    AttributeValue, Certificate, CertificateBuilder, CertificateRequest, CertificateRequestBuilder,
    CopyExtensions, Extension, Name, ReferenceIdentity, SerialNumber, SignatureAlgorithm,
    SubjectKeyIdentifier, Validity, date_time_from_unix, subject_hash,
};

use super::params::Providers;
use super::random::RandomState;
use super::{strerror, usage_error};
use crate::Io;
use crate::certtext::{self, CertOpt, DateFormat, TextOptions, TrustSettings};
use crate::config::{Config, ConfigError, DEFAULT_SECTION};
use crate::dn::{self, Note};
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{self, Access, KeySource};
use crate::keys::pass;
use crate::keys::signature::{Certifying, SignatureParams};
use crate::opts::{self, FileFormat, ParseError, Token};
use crate::x509v3::{self, Build, ExtError, Signer};

mod spec;

pub(super) use spec::SPEC;

/// A printing option, printed in the order each was last given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Print {
    Text,
    Fingerprint,
    Alias,
    Serial,
    StartDate,
    EndDate,
    Subject,
    Issuer,
    Email,
    SubjectHash,
    SubjectHashOld,
    IssuerHash,
    IssuerHashOld,
    Ext,
    OcspId,
    OcspUri,
    Purpose,
    Pubkey,
    Modulus,
    NextSerial,
    CheckEnd,
}

/// Why the command stopped, with what it printed already.
struct Stop(u8);

/// A command line, read.
#[derive(Default)]
struct Request<'a> {
    /// The providers loaded and the last `-propquery`.
    providers: Providers,
    /// How key and certificate files read: the last `-propquery` may
    /// match no decoder, and the base provider alone reads few keys.
    codecs: KeyCodecs,
    /// Whether no algorithm of the default provider can be fetched, so
    /// that nothing is signed, checked or digested: it is not loaded, or
    /// the last `-propquery` matches none of them.
    no_algorithms: bool,
    input: Option<&'a [u8]>,
    passin: Option<&'a [u8]>,
    new: bool,
    x509toreq: bool,
    req: bool,
    copy_extensions: Option<CopyExtensions>,
    inform: Option<FileFormat>,
    key: Option<&'a [u8]>,
    keyform: Option<FileFormat>,
    out: Option<&'a [u8]>,
    outform_der: bool,
    noout: bool,
    prints: Vec<Print>,
    dates: DateFormat,
    certopt: CertOpt,
    names: Option<NameOptions>,
    ext: Option<&'a [u8]>,
    multi: bool,
    checkend: Option<i64>,
    checkhost: Option<&'a [u8]>,
    checkemail: Option<&'a [u8]>,
    checkip: Option<&'a [u8]>,
    set_serial: Option<&'a [u8]>,
    not_before: Option<&'a [u8]>,
    not_after: Option<&'a [u8]>,
    days: Option<i64>,
    preserve_dates: bool,
    set_issuer: Option<&'a [u8]>,
    set_subject: Option<&'a [u8]>,
    force_pubkey: Option<&'a [u8]>,
    clrext: bool,
    extfile: Option<&'a [u8]>,
    extensions: Option<&'a [u8]>,
    sigopts: Vec<&'a [u8]>,
    /// The first `-vfyopt`, which oxi-ssl refuses: its verifiers take no
    /// signature parameters (docs/research/cli-x509.md).
    vfyopt: Option<&'a [u8]>,
    badsig: bool,
    digest: Option<&'a [u8]>,
    ca: Option<&'a [u8]>,
    ca_key: Option<&'a [u8]>,
    ca_keyform: Option<FileFormat>,
    ca_serial: Option<&'a [u8]>,
    ca_create_serial: bool,
    trustout: bool,
    setalias: Option<&'a [u8]>,
    clrtrust: bool,
    addtrust: Vec<ObjectIdentifier>,
    clrreject: bool,
    addreject: Vec<ObjectIdentifier>,
    /// Whether any option that edits trust settings was given.
    trust_edited: bool,
}

impl Request<'_> {
    /// Whether an option that marks the output trusted was given:
    /// `-addtrust`, `-addreject` or `-setalias`.
    fn trust_marked(&self) -> bool {
        !self.addtrust.is_empty() || !self.addreject.is_empty() || self.setalias.is_some()
    }
}

/// A certificate as read, with the trust settings of a TRUSTED
/// CERTIFICATE.
pub(super) struct Loaded {
    pub(super) certificate: Certificate,
    aux: Option<Vec<u8>>,
}

/// What signing reads besides the command line.
struct Signing<'r> {
    config: Option<&'r (Config, Vec<u8>)>,
    csr: Option<&'r CertificateRequest>,
    input: Option<&'r Certificate>,
    key: &'r PrivateKey,
    ca: Option<&'r Certificate>,
    /// The serial number from `-CAserial`, taken before the CA's key.
    serial: Option<SerialNumber>,
    force_pubkey: Option<&'r PublicKey>,
    digest: Option<Digest>,
    /// `-subj`, read before anything was loaded.
    subject: Option<Name>,
    /// `-set_issuer`, read with it.
    issuer: Option<Name>,
}

/// Runs `x509`. `-writerand` is written as it ends, however it ends.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match run_checked(args, &mut random, io) {
        Ok(code) | Err(Stop(code)) => code,
    };
    random.finish(code, io)
}

fn run_checked(args: &[Vec<u8>], random: &mut RandomState, io: &mut Io<'_>) -> Result<u8, Stop> {
    let request = parse(args, random, io)?;
    combinations(&request, io)?;
    let digest = match request.digest {
        Some(name) => Some(digest_named(name, io)?),
        None => None,
    };
    let config = load_extfile(&request, io)?;
    let passphrase = passphrase(&request, io)?;
    let subject = match request.set_subject {
        Some(text) => Some(name_option(text, "subject", io)?),
        None => None,
    };
    let issuer = match request.set_issuer {
        Some(text) => Some(name_option(text, "issuer", io)?),
        None => None,
    };
    let codecs = &request.codecs;
    let signing_key = match request.key {
        Some(path) => Some(load_private(
            path,
            request.keyform,
            passphrase.as_deref().map(Vec::as_slice),
            None,
            codecs,
            io,
        )?),
        None => None,
    };
    let force_pubkey = match request.force_pubkey {
        Some(path) => Some(load_public(path, request.keyform, codecs, io)?),
        None => None,
    };
    let mut loaded: Vec<Loaded> = Vec::new();
    let mut csr = None;
    if request.req {
        csr = Some(load_request(&request, io)?);
    } else if !request.new {
        if request.multi {
            loaded = load_all(request.input, request.inform, codecs, io)?;
        } else {
            loaded.push(load_certificate(
                request.input,
                request.inform,
                "certificate",
                codecs,
                io,
            )?);
        }
    }
    // A new certificate takes the key's public half before the output
    // opens, which the base provider alone cannot encode, and the oracle
    // prints only its error stack.
    if request.new && request.codecs.base_alone() {
        return Err(Stop(1));
    }
    // The oracle opens the output here, so a failure from now on leaves
    // it created and empty.
    let mut output =
        file::create_output(request.out, Access::Public, None, io).map_err(|_| Stop(1))?;
    let mut out = Vec::new();
    let code = finish(
        &request,
        Loading {
            config: config.as_ref(),
            subject,
            issuer,
            signing_key: signing_key.as_ref(),
            force_pubkey: force_pubkey.as_ref(),
            csr: csr.as_ref(),
            loaded,
            passphrase: passphrase.as_deref().map(Vec::as_slice),
            digest,
        },
        &mut out,
        io,
    );
    if let Err(error) = output.write_all(&out, io.stdout) {
        return Err(Stop(output.failed("x509", &error, io.stderr)));
    }
    code
}

/// What was read before the output opened.
struct Loading<'r> {
    config: Option<&'r (Config, Vec<u8>)>,
    subject: Option<Name>,
    issuer: Option<Name>,
    signing_key: Option<&'r PrivateKey>,
    force_pubkey: Option<&'r PublicKey>,
    csr: Option<&'r CertificateRequest>,
    loaded: Vec<Loaded>,
    passphrase: Option<&'r [u8]>,
    digest: Option<Digest>,
}

/// Everything after the output opened: the CA, signing, printing, and the
/// certificate written to `out`.
fn finish(
    request: &Request<'_>,
    loading: Loading<'_>,
    out: &mut Vec<u8>,
    io: &mut Io<'_>,
) -> Result<u8, Stop> {
    let mut loaded = loading.loaded;
    let codecs = &request.codecs;
    let ca = match request.ca {
        Some(path) => {
            Some(load_certificate(Some(path), None, "CA certificate", codecs, io)?.certificate)
        }
        None => None,
    };
    // The oracle takes the serial number, checks the input and the dates,
    // then loads the CA's key and refuses one that is not the CA's.
    let mut serial = None;
    let ca_key = match (request.ca, ca.as_ref()) {
        (Some(ca_path), Some(ca)) => {
            if request.set_serial.is_none() {
                serial = Some(ca_serial(request, io)?);
            }
            if let (None, Some(input)) = (loading.csr, loaded.first()) {
                report_input(&input.certificate, name_flags(request), io);
            }
            check_dates(request, io)?;
            let key = load_private(
                request.ca_key.unwrap_or(ca_path),
                request.ca_keyform,
                loading.passphrase,
                Some("CA private key"),
                codecs,
                io,
            )?;
            if ca.public_key().ok() != Some(key.public_key()) {
                say!(io.stderr, "CA certificate and CA private key do not match");
                return Err(Stop(1));
            }
            Some(key)
        }
        _ => None,
    };
    let key = loading.signing_key.or(ca_key.as_ref());
    if let (Some(key), true) = (key, request.x509toreq) {
        // The configuration's extensions go into the request.
        for entry in &mut loaded {
            let signing = Signing {
                config: None,
                csr: None,
                input: Some(&entry.certificate),
                key,
                ca: None,
                serial: None,
                force_pubkey: loading.force_pubkey,
                digest: loading.digest,
                subject: loading.subject.clone(),
                issuer: loading.issuer.clone(),
            };
            let ready = readied(request, &signing, &entry.certificate, io)?;
            entry.certificate = ready;
        }
    } else if let Some(key) = key {
        let signing = Signing {
            config: loading.config,
            csr: loading.csr,
            input: loaded.first().map(|loaded| &loaded.certificate),
            key,
            ca: ca.as_ref(),
            serial,
            force_pubkey: loading.force_pubkey,
            digest: loading.digest,
            subject: loading.subject,
            issuer: loading.issuer,
        };
        let issued = issue(request, signing, io)?;
        let aux = loaded.first().and_then(|loaded| loaded.aux.clone());
        loaded = vec![Loaded {
            certificate: issued,
            aux,
        }];
    } else if request.new || request.req {
        say!(
            io.stderr,
            "Must specify request signing key using -key or -CA"
        );
        return Err(Stop(1));
    }
    let mut code = 0;
    for entry in &loaded {
        let mut settings = entry
            .aux
            .as_deref()
            .and_then(TrustSettings::decode)
            .unwrap_or_default();
        edit_trust(request, &mut settings);
        let aux_bytes = (request.trust_marked() || entry.aux.is_some()).then(|| settings.encode());
        // The oracle writes the request before it prints.
        if request.x509toreq {
            let key = loading.signing_key.ok_or(Stop(1))?;
            let csr = to_request(
                request,
                loading.config,
                &entry.certificate,
                key,
                loading.digest,
                io,
            )?;
            if !request.noout {
                out.extend(encode(
                    csr.to_der(),
                    "CERTIFICATE REQUEST",
                    request.outform_der,
                ));
            }
        }
        code |= print(
            request,
            &entry.certificate,
            aux_bytes.as_deref(),
            loading.digest,
            out,
            io,
        )?;
        if request.x509toreq {
            continue;
        }
        if !request.noout {
            let mut der = entry.certificate.to_der().to_vec();
            let label = if request.trustout || request.trust_marked() {
                der.extend(aux_bytes.unwrap_or_default());
                "TRUSTED CERTIFICATE"
            } else {
                "CERTIFICATE"
            };
            out.extend(encode(&der, label, request.outform_der));
        }
    }
    Ok(code)
}

fn encode(der: &[u8], label: &str, der_form: bool) -> Vec<u8> {
    if der_form {
        der.to_vec()
    } else {
        oxi_ssl::pem::encode(label, der).as_bytes().to_vec()
    }
}

fn parse<'a>(
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<Request<'a>, Stop> {
    let mut request = Request::default();
    let usage = |error: &ParseError, io: &mut Io<'_>| Stop(usage_error("x509", &SPEC, error, io));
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
    request.no_algorithms = !request.providers.fetch();
    request.codecs.providers(&request.providers);
    if let Some(extra) = parser.params().first() {
        let error = match unlisted {
            Some(digest) => ParseError::ExtraUnknown(digest.to_vec(), extra.to_vec()),
            None => ParseError::Extra(extra.to_vec()),
        };
        return Err(usage(&error, io));
    }
    // The oracle opens the -rand files before it fetches the digest.
    random.load(io).map_err(Stop)?;
    // The digest is fetched once the options are read, under the last
    // -propquery.
    if let Some(name) = unlisted {
        if request.no_algorithms
            || std::str::from_utf8(name)
                .ok()
                .and_then(Digest::from_name)
                .is_none()
        {
            return Err(usage(&ParseError::UnknownDigest(name.to_vec()), io));
        }
        request.digest = Some(name);
    }
    Ok(request)
}

fn push_print(request: &mut Request<'_>, print: Print) {
    request.prints.retain(|&other| other != print);
    request.prints.push(print);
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
    if request
        .providers
        .take("x509", name, value, io)
        .map_err(Stop)?
    {
        if name == "propquery" {
            request.codecs.propquery(value);
        }
        return Ok(());
    }
    match name {
        "in" => request.input = Some(value),
        "passin" => request.passin = Some(value),
        "new" => request.new = true,
        "x509toreq" => request.x509toreq = true,
        "req" => request.req = true,
        "copy_extensions" => {
            request.copy_extensions = match value {
                b"none" => None,
                // An -extfile section wins over the request under copyall
                // too, as with copy.
                b"copy" | b"copyall" => Some(CopyExtensions::Copy),
                _ => {
                    say!(io.stderr, "Invalid extension copy option: ", value);
                    return Err(Stop(1));
                }
            };
        }
        "inform" => {
            request.inform = format();
            if !matches!(request.inform, Some(FileFormat::Pem | FileFormat::Der)) {
                say!(
                    io.stderr,
                    "x509: Bad format \"",
                    value,
                    "\"; must be one of:  pem der"
                );
                say!(io.stderr, "x509: Use -help for summary.");
                return Err(Stop(1));
            }
        }
        "key" | "signkey" => request.key = Some(value),
        "keyform" => request.keyform = format(),
        "out" => request.out = Some(value),
        "outform" => request.outform_der = format() == Some(FileFormat::Der),
        "nocert" | "noout" => request.noout = true,
        "text" => push_print(request, Print::Text),
        "dateopt" => {
            request.dates = match value {
                b"rfc_822" => DateFormat::Rfc822,
                b"iso_8601" => DateFormat::Iso8601,
                _ => {
                    say!(io.stderr, "Invalid date format: ", value);
                    return Err(Stop(1));
                }
            };
        }
        "certopt" => {
            if text.is_none_or(|text| request.certopt.apply(text).is_err()) {
                say!(io.stderr, "x509: Use -help for summary.");
                return Err(Stop(1));
            }
        }
        "fingerprint" => push_print(request, Print::Fingerprint),
        "alias" => push_print(request, Print::Alias),
        "serial" => push_print(request, Print::Serial),
        "startdate" => push_print(request, Print::StartDate),
        "enddate" => push_print(request, Print::EndDate),
        "dates" => {
            push_print(request, Print::StartDate);
            push_print(request, Print::EndDate);
        }
        "subject" => push_print(request, Print::Subject),
        "issuer" => push_print(request, Print::Issuer),
        "nameopt" => {
            let names = request.names.get_or_insert_with(NameOptions::new);
            if text.and_then(|text| names.push(text).ok()).is_none() {
                say!(io.stderr, "x509: Use -help for summary.");
                return Err(Stop(1));
            }
        }
        "email" => push_print(request, Print::Email),
        "hash" | "subject_hash" => push_print(request, Print::SubjectHash),
        "subject_hash_old" => push_print(request, Print::SubjectHashOld),
        "issuer_hash" => push_print(request, Print::IssuerHash),
        "issuer_hash_old" => push_print(request, Print::IssuerHashOld),
        "ext" => {
            request.ext = Some(value);
            push_print(request, Print::Ext);
        }
        "ocspid" => push_print(request, Print::OcspId),
        "ocsp_uri" => push_print(request, Print::OcspUri),
        "purpose" => push_print(request, Print::Purpose),
        "pubkey" => push_print(request, Print::Pubkey),
        "modulus" => push_print(request, Print::Modulus),
        "multi" => request.multi = true,
        "checkend" => {
            request.checkend = Some(opts::integer(value).unwrap_or(0));
            push_print(request, Print::CheckEnd);
        }
        "checkhost" => request.checkhost = Some(value),
        "checkemail" => request.checkemail = Some(value),
        "checkip" => request.checkip = Some(value),
        "set_serial" => {
            if request.set_serial.is_some() {
                say!(io.stderr, "Serial number supplied twice");
                say!(io.stderr, "x509: Use -help for summary.");
                return Err(Stop(1));
            }
            if serial_value(value).is_none() {
                say!(io.stderr, "x509: Use -help for summary.");
                return Err(Stop(1));
            }
            request.set_serial = Some(value);
        }
        "next_serial" => push_print(request, Print::NextSerial),
        "not_before" => request.not_before = Some(value),
        "not_after" => request.not_after = Some(value),
        "days" => request.days = Some(opts::integer(value).unwrap_or(0)),
        "preserve_dates" => request.preserve_dates = true,
        "set_issuer" => request.set_issuer = Some(value),
        "set_subject" | "subj" => request.set_subject = Some(value),
        "force_pubkey" => request.force_pubkey = Some(value),
        "clrext" => request.clrext = true,
        "extfile" => request.extfile = Some(value),
        "extensions" => request.extensions = Some(value),
        "sigopt" => request.sigopts.push(value),
        "vfyopt" => {
            request.vfyopt.get_or_insert(value);
        }
        "badsig" => request.badsig = true,
        "CA" => request.ca = Some(value),
        "CAkey" => request.ca_key = Some(value),
        "CAkeyform" => request.ca_keyform = format(),
        "CAserial" => request.ca_serial = Some(value),
        "CAcreateserial" => request.ca_create_serial = true,
        "trustout" => request.trustout = true,
        "setalias" => {
            request.setalias = Some(value);
            request.trust_edited = true;
        }
        "clrtrust" => {
            request.clrtrust = true;
            request.trust_edited = true;
        }
        "clrreject" => {
            request.clrreject = true;
            request.trust_edited = true;
        }
        "addtrust" | "addreject" => {
            let Some(oid) = x509v3::object(value) else {
                say!(io.stderr, "x509: Unknown trust object value: ", value);
                return Err(Stop(1));
            };
            if name == "addtrust" {
                request.addtrust.push(oid);
            } else {
                request.addreject.push(oid);
            }
            request.trust_edited = true;
        }
        // -CAform changes nothing oxi-ssl does.
        _ => {}
    }
    Ok(())
}

/// The checks of how options combine, in the oracle's order.
fn combinations(request: &Request<'_>, io: &mut Io<'_>) -> Result<(), Stop> {
    let fail = |io: &mut Io<'_>, line: &str| {
        say!(io.stderr, line);
        Err(Stop(1))
    };
    if request.new {
        if request.input.is_some() {
            return fail(io, "The -in option cannot be used with -new");
        }
        if request.req {
            return fail(io, "The -req option cannot be used with -new");
        }
        if request.set_subject.is_none() {
            return fail(
                io,
                "The -new option requires a subject to be set using -subj",
            );
        }
    }
    if request.key.is_some() && request.ca.is_some() {
        return fail(io, "Cannot use both -key/-signkey and -CA option");
    }
    if request.ca.is_none() {
        for (given, option) in [
            (request.ca_key.is_some(), "CAkey"),
            (request.ca_keyform.is_some(), "CAkeyform"),
            (request.ca_serial.is_some(), "CAserial"),
            (request.ca_create_serial, "CAcreateserial"),
        ] {
            if given {
                say!(
                    io.stderr,
                    "Warning: ignoring -",
                    option,
                    " option since -CA option is not given"
                );
            }
        }
    }
    let signing = request.new || request.req || request.key.is_some() || request.ca.is_some();
    let signing_only = request.set_serial.is_some()
        || request.not_before.is_some()
        || request.not_after.is_some()
        || request.days.is_some()
        || request.preserve_dates
        || request.set_issuer.is_some()
        || request.set_subject.is_some()
        || request.force_pubkey.is_some()
        || request.clrext
        || request.extfile.is_some()
        || request.extensions.is_some()
        || !request.sigopts.is_empty();
    if !signing && signing_only {
        return fail(
            io,
            "The set_serial, not_before, not_after, days, preserve_dates, set_issuer, \
             set_subject, subj, force_pubkey, clrext, extfile, extensions and sigopt options \
             are only valid when signing a new certificate",
        );
    }
    if request.x509toreq && request.key.is_none() {
        return fail(io, "Must specify request signing key using -key");
    }
    Ok(())
}

fn digest_named(name: &[u8], io: &mut Io<'_>) -> Result<Digest, Stop> {
    let digest = std::str::from_utf8(name)
        .ok()
        .and_then(Digest::from_name)
        .ok_or(Stop(1))?;
    if matches!(digest, Digest::Shake128 | Digest::Shake256) {
        say!(io.stderr, "Out of memory");
        return Err(Stop(1));
    }
    Ok(digest)
}

/// The extension file and the section of it to use, checked as the
/// oracle checks it before anything is loaded.
fn load_extfile(request: &Request<'_>, io: &mut Io<'_>) -> Result<Option<(Config, Vec<u8>)>, Stop> {
    let config = match request.extfile {
        Some(path) => match Config::load(&opts::path(path)) {
            Ok(config) => config,
            Err(ConfigError::Open(_)) => {
                say!(io.stderr, "Error opening: ", path);
                return Err(Stop(1));
            }
            Err(ConfigError::Syntax { .. }) => {
                say!(io.stderr, "Error loading configuration from: ", path);
                return Err(Stop(1));
            }
        },
        None if request.extensions.is_some() => Config::default(),
        None => return Ok(None),
    };
    let section = match request.extensions {
        Some(section) => section.to_vec(),
        None => match config
            .section(DEFAULT_SECTION)
            .and_then(|s| s.get(b"extensions"))
        {
            Some(section) => section.to_vec(),
            None => DEFAULT_SECTION.to_vec(),
        },
    };
    if x509v3::build(&config, &section, Build::Check, Vec::new()).is_err() {
        say!(io.stderr, "Error checking extension section ", section);
        return Err(Stop(1));
    }
    Ok(Some((config, section)))
}

fn passphrase(request: &Request<'_>, io: &mut Io<'_>) -> Result<Option<pass::Passphrase>, Stop> {
    let passphrases = pass::fetch("x509", request.passin, None, "Error getting password", io)
        .map_err(|_| Stop(1))?;
    Ok(passphrases.input)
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

fn load_public(
    path: &[u8],
    format: Option<FileFormat>,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<PublicKey, Stop> {
    let source = KeySource {
        path: Some(path),
        format,
        description: Some("public key"),
        passphrase: None,
    };
    source.public_key(codecs, io).map_err(|_| Stop(1))
}

/// The bytes of `-in`, or stdin, or the oracle's message naming `what`.
/// Each is read up to 16 MiB: a longer file does not open, `File too
/// large`, and longer input on stdin is input that holds nothing, where
/// the oracle reads `/dev/zero` for as long as it lasts.
///
/// Under a `-propquery` that matches no decoder, a certificate file does not
/// open, as the oracle's store does not open it.
fn read_input(
    path: Option<&[u8]>,
    what: &str,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<Vec<u8>, Stop> {
    if !codecs.decodable() {
        let crate::verification::Stop(code) =
            crate::verification::unfetched(path.unwrap_or(b"<stdin>"), what, io);
        return Err(Stop(code));
    }
    match path {
        None | Some(b"-") => Ok(file::read_capped(&mut io.stdin, 0).unwrap_or_default()),
        Some(name) => crate::verification::read_file(&opts::path(name), name, what, io)
            .map_err(|crate::verification::Stop(code)| Stop(code)),
    }
}

const PEM_LABELS: [&str; 3] = ["CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"];

/// The first DER element of `body` and what follows it.
fn first_element(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut reader = Reader::new(body);
    let element = reader.read_element().ok()?;
    let length = element.contents().len();
    let header = if length < 0x80 {
        2
    } else {
        2 + (usize::BITS - length.leading_zeros()).div_ceil(8) as usize
    };
    let used = header + length;
    (used <= body.len()).then(|| body.split_at(used))
}

/// Every certificate in `bytes`, with its trust settings: the PEM blocks
/// of the three certificate labels, or one DER certificate.
pub(super) fn certificates_in(bytes: &[u8], format: Option<FileFormat>) -> Vec<Loaded> {
    let pem = bytes.windows(11).any(|window| window == b"-----BEGIN ");
    let mut found = Vec::new();
    if format != Some(FileFormat::Der) && pem {
        for block in oxi_ssl::pem::decode_all(bytes).unwrap_or_default() {
            if !PEM_LABELS.contains(&block.label()) {
                continue;
            }
            let trusted = block.label() == "TRUSTED CERTIFICATE";
            let (der, aux) = if trusted {
                match first_element(block.contents()) {
                    Some(split) => split,
                    None => continue,
                }
            } else {
                (block.contents(), &[][..])
            };
            if let Ok(certificate) = Certificate::from_der(der) {
                found.push(Loaded {
                    certificate,
                    aux: (trusted && !aux.is_empty()).then(|| aux.to_vec()),
                });
            }
        }
        return found;
    }
    if format != Some(FileFormat::Pem)
        && let Ok(certificate) = Certificate::from_der(bytes)
    {
        found.push(Loaded {
            certificate,
            aux: None,
        });
    }
    found
}

fn load_certificate(
    path: Option<&[u8]>,
    format: Option<FileFormat>,
    what: &str,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<Loaded, Stop> {
    let bytes = read_input(path, what, codecs, io)?;
    match certificates_in(&bytes, format).into_iter().next() {
        Some(found) => Ok(found),
        None => {
            let name = path.unwrap_or(b"<stdin>");
            say!(io.stderr, "Could not find or decode ", what, " from ", name);
            Err(Stop(1))
        }
    }
}

fn load_all(
    path: Option<&[u8]>,
    format: Option<FileFormat>,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<Vec<Loaded>, Stop> {
    let bytes = read_input(path, "certificate", codecs, io)?;
    let found = certificates_in(&bytes, format);
    if found.is_empty() {
        let name = path.unwrap_or(b"<stdin>");
        say!(
            io.stderr,
            "Could not find or decode certificate from ",
            name
        );
        return Err(Stop(1));
    }
    Ok(found)
}

fn load_request(request: &Request<'_>, io: &mut Io<'_>) -> Result<CertificateRequest, Stop> {
    let (path, format) = (request.input, request.inform);
    // A folder, and a file past 16 MiB, hold no request.
    let bytes = match path {
        Some(name) if name != b"-" => match file::read_file_or_empty(&opts::path(name)) {
            Ok(bytes) => bytes,
            Err(error) => {
                say!(
                    io.stderr,
                    "Can't open \"",
                    name,
                    "\" for reading, ",
                    strerror(&error)
                );
                say!(
                    io.stderr,
                    "error: unable to load certificate request input from file '",
                    name,
                    "'"
                );
                return Err(Stop(1));
            }
        },
        _ => read_input(None, "certificate request input", &KeyCodecs::default(), io)?,
    };
    let pem = bytes.windows(11).any(|window| window == b"-----BEGIN ");
    let parsed = if format != Some(FileFormat::Der) && pem {
        CertificateRequest::from_pem(&bytes)
    } else {
        CertificateRequest::from_der(&bytes)
    };
    let csr = parsed.map_err(|_| {
        if format == Some(FileFormat::Der) {
            say!(io.stderr, "Unable to load certificate request input");
        } else {
            let name = path.unwrap_or(b"(null)");
            say!(
                io.stderr,
                "error: unable to load certificate request input from file '",
                name,
                "'"
            );
        }
        Stop(1)
    })?;
    // The oracle checks the self-signature as it loads the request, then
    // again, and refuses the parameter each time.
    if let Some(vfyopt) = request.vfyopt {
        say!(io.stderr, "parameter error \"", vfyopt, "\"");
        say!(
            io.stderr,
            "Warning: error while verifying CSR self-signature"
        );
        say!(io.stderr, "parameter error \"", vfyopt, "\"");
        say!(
            io.stderr,
            "Error while verifying certificate request self-signature"
        );
        return Err(Stop(1));
    }
    // The base provider alone loads no public key from the request, to
    // check its signature with or to certify.
    if request.codecs.base_alone() {
        say!(
            io.stderr,
            "Warning: error while verifying CSR self-signature"
        );
        say!(io.stderr, "Error unpacking public key from CSR");
        return Err(Stop(1));
    }
    // Without the default provider's algorithms the signature checks as
    // one that does not match.
    if request.no_algorithms || csr.verify_self_signature().is_err() {
        say!(
            io.stderr,
            "Warning: CSR self-signature does not match the contents"
        );
        say!(
            io.stderr,
            "Certificate request self-signature did not match the contents"
        );
        return Err(Stop(1));
    }
    let flags = name_flags(request);
    let newline: &[u8] = if flags.is_multiline() { b"\n" } else { b"" };
    say!(io.stderr, "Certificate request self-signature ok");
    say!(
        io.stderr,
        "subject=",
        newline,
        csr.subject().print(flags, NameContext::Field)
    );
    Ok(csr)
}

fn edit_trust(request: &Request<'_>, settings: &mut TrustSettings) {
    if request.clrtrust {
        settings.trust.clear();
        settings.has_trust = false;
    }
    if request.clrreject {
        settings.reject.clear();
        settings.has_reject = false;
    }
    if let Some(alias) = request.setalias {
        settings.alias = Some(alias.to_vec());
    }
    for oid in &request.addtrust {
        settings.trust.push(oid.clone());
        settings.has_trust = true;
    }
    for oid in &request.addreject {
        settings.reject.push(oid.clone());
        settings.has_reject = true;
    }
}

/// The seconds since 1970 now.
pub(super) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// A `-not_before` or `-not_after` value: `today`, `YYMMDDHHMMSSZ` or
/// `YYYYMMDDHHMMSSZ`.
pub(super) fn parse_time(text: &[u8]) -> Option<DateTime> {
    if text == b"today" {
        return date_time_from_unix(now()).ok();
    }
    let digits = text.strip_suffix(b"Z")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<u16> {
        std::str::from_utf8(digits.get(range)?).ok()?.parse().ok()
    };
    let (year, rest) = match digits.len() {
        12 => {
            let short = number(0..2)?;
            (
                if short >= 50 {
                    1900 + short
                } else {
                    2000 + short
                },
                2,
            )
        }
        14 => (number(0..4)?, 4),
        _ => return None,
    };
    let field = |at: usize| number(rest + at..rest + at + 2).and_then(|n| u8::try_from(n).ok());
    DateTime::new(year, field(0)?, field(2)?, field(4)?, field(6)?, field(8)?).ok()
}

/// A `-set_serial` value: decimal, or hex after `0x`, maybe negative, as
/// its sign and magnitude.
pub(super) fn serial_value(text: &[u8]) -> Option<(bool, Vec<u8>)> {
    match text.strip_prefix(b"-") {
        Some(rest) => magnitude_of(rest).map(|magnitude| (true, magnitude)),
        None => magnitude_of(text).map(|magnitude| (false, magnitude)),
    }
}

/// A number in decimal, or in hex after `0x`, as its magnitude's octets.
fn magnitude_of(text: &[u8]) -> Option<Vec<u8>> {
    let (radix, digits) = match text
        .strip_prefix(b"0x")
        .or_else(|| text.strip_prefix(b"0X"))
    {
        Some(hex) => (16u32, hex),
        None => (10, text),
    };
    if digits.is_empty() {
        return None;
    }
    let mut magnitude = vec![0u8];
    for &digit in digits {
        let mut carry = char::from(digit).to_digit(radix)?;
        for byte in magnitude.iter_mut().rev() {
            let product = u32::from(*byte) * radix + carry;
            *byte = (product & 0xff) as u8;
            carry = product >> 8;
        }
        while carry > 0 {
            magnitude.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let start = magnitude
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(magnitude.len());
    Some(magnitude.split_off(start))
}

/// The serial number of a certificate a CA issues: `-set_serial`, the
/// next number of the serial file, or a random one.
fn ca_serial(request: &Request<'_>, io: &mut Io<'_>) -> Result<SerialNumber, Stop> {
    let ca = request.ca.unwrap_or_default();
    let file: Vec<u8> = match request.ca_serial {
        Some(file) => file.to_vec(),
        None => {
            let base = match ca.iter().rposition(|&byte| byte == b'.') {
                Some(dot) if !ca[dot..].contains(&b'/') => &ca[..dot],
                _ => ca,
            };
            [base, b".srl"].concat()
        }
    };
    // A folder, and a file past 16 MiB, hold no number.
    let path = opts::path(&file);
    let serial = match file::read_file_or_empty(&path) {
        Ok(text) => {
            let digits: Vec<u8> = text
                .iter()
                .copied()
                .take_while(u8::is_ascii_hexdigit)
                .collect();
            let mut magnitude = hex_digits(&digits).ok_or_else(|| {
                say!(io.stderr, "Unable to load number from ", file);
                Stop(1)
            })?;
            increment(&mut magnitude);
            magnitude
        }
        Err(_) if request.ca_create_serial => random_serial()?,
        Err(_) if request.ca_serial.is_none() => {
            return SerialNumber::generate(&mut SystemRng).map_err(|_| Stop(1));
        }
        Err(error) => {
            say!(io.stderr, file, ": ", strerror(&error));
            return Err(Stop(1));
        }
    };
    let mut hex: String = serial.iter().map(|byte| format!("{byte:02X}")).collect();
    if hex.is_empty() {
        hex.push_str("00");
    }
    hex.push('\n');
    if let Err(error) = std::fs::write(&path, hex) {
        say!(io.stderr, file, ": ", strerror(&error));
        return Err(Stop(1));
    }
    SerialNumber::from_unsigned(&serial).map_err(|_| Stop(1))
}

fn random_serial() -> Result<Vec<u8>, Stop> {
    let serial = SerialNumber::generate(&mut SystemRng).map_err(|_| Stop(1))?;
    let bytes = serial.as_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    Ok(bytes[start..].to_vec())
}

fn hex_digits(digits: &[u8]) -> Option<Vec<u8>> {
    if digits.is_empty() {
        return None;
    }
    let padded: Vec<u8> = if digits.len() % 2 == 1 {
        std::iter::once(b'0')
            .chain(digits.iter().copied())
            .collect()
    } else {
        digits.to_vec()
    };
    padded
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn increment(magnitude: &mut Vec<u8>) {
    for byte in magnitude.iter_mut().rev() {
        let (sum, carry) = byte.overflowing_add(1);
        *byte = sum;
        if !carry {
            return;
        }
    }
    magnitude.insert(0, 1);
}

/// Why `-sigopt` gives no signature.
pub(super) enum Unsigned<'s> {
    /// The oracle's `parameter error "OPT"`: an option this key does not
    /// take, a value it refuses, or one that asks for a signature no
    /// certificate algorithm names.
    Parameter(&'s [u8]),
    /// A digest or padding the key cannot sign with, which the oracle
    /// reports with its error stack alone.
    Silent,
}

/// The signature algorithm `key` signs with under `digest` and the
/// `-sigopt` values, and whether it signs deterministically. Each option
/// is set as the oracle sets a signature parameter of the key's type
/// (`keys::signature`), after the digest for the keys that sign one.
pub(super) fn signature_algorithm<'s>(
    key: &PrivateKey,
    digest: Option<Digest>,
    sigopts: &[&'s [u8]],
) -> Result<(SignatureAlgorithm, bool), Unsigned<'s>> {
    use oxi_ssl::pkcs::KeyAlgorithm;
    let public = key.public_key();
    let algorithm = public.algorithm();
    let mut params = SignatureParams::for_key(&public, false);
    let signs_digest = matches!(
        algorithm,
        KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss | KeyAlgorithm::Ec
    );
    let digest = if signs_digest {
        let digest = digest.unwrap_or_else(|| params.default_digest());
        params.prehashed(digest).ok_or(Unsigned::Silent)?;
        Some(digest)
    } else {
        None
    };
    // The option that last turned the parameters to a signature no
    // certificate algorithm names, which the refusal names.
    let mut unlisted = None;
    for &sigopt in sigopts {
        let (name, value) = crate::keys::split_pkeyopt(sigopt);
        value
            .and_then(|value| params.set(algorithm, name, value))
            .ok_or(Unsigned::Parameter(sigopt))?;
        let now_unlisted = params.certifying(key) == Certifying::Unlisted;
        unlisted = match (now_unlisted, unlisted) {
            (false, _) => None,
            (true, None) => Some(sigopt),
            (true, earlier) => earlier,
        };
    }
    match params.certifying(key) {
        Certifying::Signs { deterministic } => {
            let row =
                oxi_ssl::x509::Algorithm::for_key(algorithm, digest).ok_or(Unsigned::Silent)?;
            Ok((row.into(), deterministic))
        }
        Certifying::Pss { digest, mgf1, salt } => {
            let parameters = oxi_ssl::x509::RsaPssParameters {
                digest,
                mgf1_digest: mgf1,
                salt_length: u64::try_from(salt).map_err(|_| Unsigned::Silent)?,
            };
            Ok((SignatureAlgorithm::RsaPss(parameters), false))
        }
        Certifying::Fails => Err(Unsigned::Silent),
        Certifying::Unlisted => Err(unlisted.map_or(Unsigned::Silent, Unsigned::Parameter)),
    }
}

pub(super) fn subject_key_id(certificate: &Certificate) -> Option<Vec<u8>> {
    certificate
        .extensions()
        .find::<SubjectKeyIdentifier>()
        .ok()
        .flatten()
        .map(|id| id.0)
}

pub(super) fn alt_names(certificate: &Certificate) -> Option<Vec<u8>> {
    let extension = certificate
        .extensions()
        .iter()
        .find(|extension| extension.oid().to_string() == "2.5.29.17")?;
    Reader::new(extension.value())
        .read_element()
        .ok()
        .map(|element| element.contents().to_vec())
}

fn print_notes(notes: &[Note], io: &mut Io<'_>) {
    for note in notes {
        match note {
            Note::Warning(line) => say!(io.stderr, "x509 warning: ", line),
            Note::Hint(line) => say!(io.stderr, "x509 hint: ", line),
        }
    }
}

fn name_option(text: &[u8], role: &str, io: &mut Io<'_>) -> Result<Name, Stop> {
    match dn::parse_name(text, role) {
        Ok((name, notes)) => {
            print_notes(&notes, io);
            Ok(name)
        }
        Err(line) => {
            say!(io.stderr, "x509: ", line);
            Err(Stop(1))
        }
    }
}

fn validity(
    request: &Request<'_>,
    input: Option<&Certificate>,
    io: &mut Io<'_>,
) -> Result<Validity, Stop> {
    if request.preserve_dates
        && let Some(input) = input
    {
        return Ok(*input.validity());
    }
    let start = match request.not_before {
        Some(text) => parse_time(text).ok_or_else(|| {
            say!(io.stderr, "Invalid start date: ", text);
            Stop(1)
        })?,
        None => date_time_from_unix(now()).map_err(|_| Stop(1))?,
    };
    let end = match request.not_after {
        Some(text) => parse_time(text).ok_or_else(|| {
            say!(io.stderr, "Invalid end date: ", text);
            Stop(1)
        })?,
        None => {
            let days = request.days.unwrap_or(30);
            date_time_from_unix(now() + days * 86_400).map_err(|_| Stop(1))?
        }
    };
    if unix_of(&end) < unix_of(&start) {
        say!(io.stderr, "Error: end date before start date");
        return Err(Stop(1));
    }
    Ok(Validity::new(start, end))
}

/// Signs the certificate: a new one (`-new`), one for a request (`-req`),
/// or the input certificate again, with `-key` or as `-CA`.
fn issue(
    request: &Request<'_>,
    signing: Signing<'_>,
    io: &mut Io<'_>,
) -> Result<Certificate, Stop> {
    let builder = prepare(request, &signing, io)?;
    // Without the default provider's algorithms no signature starts, and
    // the oracle prints only its error stack.
    if request.no_algorithms {
        return Err(Stop(1));
    }
    let (algorithm, deterministic) =
        match signature_algorithm(signing.key, signing.digest, &request.sigopts) {
            Ok(found) => found,
            Err(Unsigned::Parameter(sigopt)) => {
                say!(io.stderr, "parameter error \"", sigopt, "\"");
                return Err(Stop(1));
            }
            // The oracle prints only its error stack.
            Err(Unsigned::Silent) => return Err(Stop(1)),
        };
    let signed = if deterministic {
        builder.sign_deterministic(signing.key, algorithm)
    } else {
        builder.sign(signing.key, algorithm, &mut SystemRng)
    };
    let mut certificate = signed.map_err(|_| {
        say!(io.stderr, "x509: Error signing certificate");
        Stop(1)
    })?;
    if request.badsig {
        let mut der = certificate.to_der().to_vec();
        if let Some(last) = der.last_mut() {
            *last ^= 1;
        }
        certificate = Certificate::from_der(&der).map_err(|_| Stop(1))?;
    }
    Ok(certificate)
}

/// What `-x509toreq` prints and turns into a request: the input as the
/// oracle readies it for a self-signature, with the subject, issuer,
/// serial number, validity and public key that signing would give it,
/// over the input's own signature, since the oracle signs the request in
/// its place (docs/research/cli-x509.md).
fn readied(
    request: &Request<'_>,
    signing: &Signing<'_>,
    input: &Certificate,
    io: &mut Io<'_>,
) -> Result<Certificate, Stop> {
    let tbs = prepare(request, signing, io)?
        .tbs_der(input.tbs_signature())
        .map_err(|_| Stop(1))?;
    let mut signature = Writer::new();
    signature.write(&BitString::new(0, input.signature_value()).map_err(|_| Stop(1))?);
    let mut body = tbs;
    body.extend(input.signature_algorithm().to_der());
    body.extend(signature.into_vec());
    let mut writer = Writer::new();
    writer.element(Tag::SEQUENCE, &body);
    Certificate::from_der(&writer.into_vec()).map_err(|_| Stop(1))
}

/// Refuses a `-not_before` or `-not_after` that is not a time.
fn check_dates(request: &Request<'_>, io: &mut Io<'_>) -> Result<(), Stop> {
    for (value, which) in [(request.not_before, "start"), (request.not_after, "end")] {
        if let Some(value) = value
            && parse_time(value).is_none()
        {
            say!(
                io.stderr,
                which,
                " date is invalid, it should be \"today\" or have format [CC]YYMMDDHHMMSSZ"
            );
            return Err(Stop(1));
        }
    }
    Ok(())
}

/// Everything a signature by `-key` or `-CA` covers, from the options and
/// what was loaded.
fn prepare(
    request: &Request<'_>,
    signing: &Signing<'_>,
    io: &mut Io<'_>,
) -> Result<CertificateBuilder, Stop> {
    check_dates(request, io)?;
    let mut subject = match (signing.subject.clone(), signing.csr, signing.input) {
        (Some(name), _, _) => name,
        (None, Some(csr), _) => csr.subject().clone(),
        (None, None, Some(input)) => input.subject().clone(),
        (None, None, None) => return Err(Stop(1)),
    };
    let public = match (signing.force_pubkey, signing.ca, signing.csr, signing.input) {
        (Some(key), ..) => key.clone(),
        (None, Some(_), Some(csr), _) => csr.public_key().map_err(|_| Stop(1))?,
        (None, Some(_), None, Some(input)) => input.public_key().map_err(|_| Stop(1))?,
        _ => signing.key.public_key(),
    };
    if signing.ca.is_none() && public != signing.key.public_key() {
        say!(
            io.stderr,
            "Warning: Signature key and public key of cert do not match"
        );
    }
    let issuer_name = match (signing.issuer.clone(), signing.ca) {
        (Some(name), _) => name,
        (None, Some(ca)) => ca.subject().clone(),
        (None, None) => subject.clone(),
    };
    let serial = match (request.set_serial, signing.serial.clone(), signing.input) {
        (Some(text), _, _) => {
            // RFC 5280 section 4.1.2.2: a serial number is positive and at
            // most 20 octets. The oracle writes zero, negative and longer
            // numbers too.
            let positive = serial_value(text)
                .filter(|(negative, magnitude)| !negative && !magnitude.is_empty());
            let Some((_, magnitude)) = positive else {
                say!(io.stderr, "x509: Serial number must be positive: ", text);
                return Err(Stop(1));
            };
            let Ok(serial) = SerialNumber::from_unsigned(&magnitude) else {
                say!(
                    io.stderr,
                    "x509: Serial number must be at most 20 octets: ",
                    text
                );
                return Err(Stop(1));
            };
            serial
        }
        (None, Some(serial), _) => serial,
        (None, None, Some(input)) => input.serial_number().clone(),
        (None, None, None) => SerialNumber::generate(&mut SystemRng).map_err(|_| Stop(1))?,
    };
    let validity = validity(request, signing.input, io)?;
    // The configuration's lines replace or remove what the certificate
    // signed again, or the request under -copy_extensions, holds.
    let mut extensions: Vec<Extension> = Vec::new();
    if let Some(input) = signing.input
        && !request.clrext
    {
        extensions.extend(input.extensions().iter().cloned());
    }
    if let (Some(csr), Some(_)) = (signing.csr, request.copy_extensions)
        && let Some(requested) = csr.requested_extensions()
    {
        extensions.extend(requested.iter().cloned());
    }
    if let Some((config, section)) = signing.config {
        let signer_key = signing.key.public_key();
        let signer = match signing.ca {
            Some(ca) => Signer::Issuer(x509v3::Issuer {
                issuer_name: ca.issuer().clone(),
                serial: ca.serial_number().as_bytes().to_vec(),
                key_id: subject_key_id(ca),
                alt_names: alt_names(ca),
            }),
            None if signer_key == public => Signer::Subject,
            None => Signer::Key(signer_key.to_der()),
        };
        let mut context = x509v3::Context {
            subject: subject.clone(),
            subject_key: public.to_der(),
            serial: serial.as_bytes().to_vec(),
            signer,
        };
        extensions = x509v3::build(config, section, Build::Add(&mut context), extensions).map_err(
            |error| {
                let line = match error {
                    ExtError::Check => "Error checking extension section ",
                    ExtError::Add => "Error adding extensions from section ",
                };
                say!(io.stderr, line, section);
                Stop(1)
            },
        )?;
        subject = context.subject;
    }
    let mut builder = CertificateBuilder::new(serial, issuer_name, validity, subject, &public);
    for extension in extensions {
        builder = builder.extension(extension);
    }
    Ok(builder)
}

pub(super) fn unix_of(time: &DateTime) -> i64 {
    let days = days_from_civil(
        i64::from(time.year()),
        i64::from(time.month()),
        i64::from(time.day()),
    );
    days * 86_400
        + i64::from(time.hour()) * 3600
        + i64::from(time.minute()) * 60
        + i64::from(time.second())
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// `-x509toreq`: a request for the certificate's subject, signed by `-key`.
fn to_request(
    request: &Request<'_>,
    config: Option<&(Config, Vec<u8>)>,
    certificate: &Certificate,
    key: &PrivateKey,
    digest: Option<Digest>,
    io: &mut Io<'_>,
) -> Result<CertificateRequest, Stop> {
    let mut extensions: Vec<Extension> = Vec::new();
    if request.copy_extensions.is_some() && !request.clrext {
        for extension in certificate.extensions() {
            let id = extension.oid().to_string();
            if id != "2.5.29.14" && id != "2.5.29.35" {
                extensions.push(extension.clone());
            }
        }
    }
    if let Some((config, section)) = config {
        let mut context = x509v3::Context {
            subject: certificate.subject().clone(),
            subject_key: key.public_key().to_der(),
            serial: certificate.serial_number().as_bytes().to_vec(),
            signer: Signer::Subject,
        };
        extensions =
            x509v3::build(config, section, Build::Add(&mut context), extensions).map_err(|_| {
                say!(io.stderr, "Error adding extensions from section ", section);
                Stop(1)
            })?;
    }
    let mut builder = CertificateRequestBuilder::new(certificate.subject().clone());
    if !extensions.is_empty() {
        builder = builder.extensions(extensions).map_err(|_| Stop(1))?;
    }
    if request.no_algorithms {
        return Err(Stop(1));
    }
    let (algorithm, deterministic) =
        signature_algorithm(key, digest, &request.sigopts).map_err(|_| Stop(1))?;
    let signed = if deterministic {
        builder.sign_deterministic(key, algorithm)
    } else {
        builder.sign(key, algorithm, &mut SystemRng)
    };
    signed.map_err(|_| Stop(1))
}

/// What the oracle prints before re-signing a certificate with `-CA`: the
/// input verified alone, against no trust anchor and not even the CA, each
/// failure with its subject, but that a certificate signs itself.
fn report_input(input: &Certificate, flags: oxi_ssl::x509::NameFlags, io: &mut Io<'_>) {
    use oxi_ssl::x509::{Continuation, TrustStore, VerifyErrorKind, VerifyEvent, VerifyOptions};
    let Ok(time) = date_time_from_unix(now()) else {
        return;
    };
    let options = VerifyOptions::new(time);
    let report = oxi_ssl::x509::verify_report(
        input,
        &[],
        &TrustStore::new(),
        &options,
        Continuation::Always,
    );
    for event in report.events() {
        let VerifyEvent::Failed(error) = event else {
            continue;
        };
        if error.kind() == VerifyErrorKind::DepthZeroSelfSignedCert {
            continue;
        }
        if let Some(certificate) = report.certificate(event) {
            say!(
                io.stderr,
                "subject=",
                certificate.subject().print(flags, NameContext::Field)
            );
        }
        say!(
            io.stderr,
            format!(
                "Error with certificate - error {} at depth {}",
                error.code(),
                error.depth()
            )
        );
        say!(io.stderr, error.text());
    }
}

/// The `-nameopt` flags, or the default.
fn name_flags(request: &Request<'_>) -> oxi_ssl::x509::NameFlags {
    request
        .names
        .as_ref()
        .map_or_else(|| NameOptions::new().flags(), NameOptions::flags)
}

/// Prints what the printing options ask, then the self-check. Returns the
/// exit status they set.
fn print(
    request: &Request<'_>,
    certificate: &Certificate,
    aux: Option<&[u8]>,
    digest: Option<Digest>,
    out: &mut Vec<u8>,
    io: &mut Io<'_>,
) -> Result<u8, Stop> {
    let flags = name_flags(request);
    let needs_key = request
        .prints
        .iter()
        .any(|print| matches!(print, Print::Pubkey | Print::Modulus));
    // The base provider alone loads no certificate's public key.
    let loads = !request.codecs.base_alone()
        && (certificate.public_key().is_ok() || curve_only(certificate));
    if needs_key && !loads {
        say!(io.stderr, "Error getting public key");
        return Err(Stop(1));
    }
    let mut code = 0;
    for print in &request.prints {
        match print {
            Print::Text => {
                // -dateopt changes -dates alone; -text prints RFC 822.
                let options = TextOptions {
                    names: flags,
                    dates: DateFormat::Rfc822,
                    certopt: request.certopt,
                    aux,
                    keys: !request.codecs.base_alone(),
                };
                out.extend(certtext::certificate(certificate, &options));
            }
            // Without the default provider's algorithms no digest starts:
            // the oracle stops at the fingerprint, and leaves the OCSP
            // hashes after their label.
            Print::Fingerprint if request.no_algorithms => {
                say!(io.stderr, "Unknown digest");
                return Err(Stop(1));
            }
            Print::OcspId if request.no_algorithms => {
                out.extend_from_slice(OCSP_SUBJECT_LABEL);
            }
            Print::Fingerprint => {
                let hash = hash(digest.unwrap_or(Digest::Sha1), certificate.to_der());
                out.extend_from_slice(request.digest.unwrap_or(b"SHA1"));
                out.extend_from_slice(b" Fingerprint=");
                out.extend(upper_hex(&hash, ":"));
                out.push(b'\n');
            }
            Print::Alias => {
                match aux.and_then(TrustSettings::decode).and_then(|s| s.alias) {
                    Some(alias) => out.extend(alias),
                    None => out.extend_from_slice(b"<No Alias>"),
                }
                out.push(b'\n');
            }
            Print::Serial => {
                out.extend_from_slice(b"serial=");
                out.extend(serial_hex(certificate.serial_number().as_bytes()));
                out.push(b'\n');
            }
            Print::NextSerial => {
                let mut magnitude = certificate.serial_number().as_bytes().to_vec();
                increment(&mut magnitude);
                out.extend(serial_hex(&magnitude));
                out.push(b'\n');
            }
            Print::StartDate | Print::EndDate => {
                let validity = certificate.validity();
                let (label, time) = if *print == Print::StartDate {
                    ("notBefore=", &validity.not_before)
                } else {
                    ("notAfter=", &validity.not_after)
                };
                out.extend(
                    format!("{label}{}\n", certtext::time_text(time, request.dates)).into_bytes(),
                );
            }
            Print::Subject | Print::Issuer => {
                let (label, name) = if *print == Print::Subject {
                    (&b"subject="[..], certificate.subject())
                } else {
                    (&b"issuer="[..], certificate.issuer())
                };
                out.extend_from_slice(label);
                if flags.is_multiline() {
                    out.push(b'\n');
                }
                out.extend(name.print(flags, NameContext::Field));
                out.push(b'\n');
            }
            Print::Email => {
                for email in emails(certificate) {
                    out.extend(email);
                    out.push(b'\n');
                }
            }
            // The base provider alone has neither SHA-1 nor MD5 to hash a
            // name with, and the oracle prints the hash it failed to make.
            Print::SubjectHash
            | Print::IssuerHash
            | Print::SubjectHashOld
            | Print::IssuerHashOld
                if request.codecs.base_alone() =>
            {
                hash_line(out, 0);
            }
            Print::SubjectHash => hash_line(out, subject_hash(certificate.subject())),
            Print::IssuerHash => hash_line(out, subject_hash(certificate.issuer())),
            Print::SubjectHashOld => old_hash_line(out, certificate.subject()),
            Print::IssuerHashOld => old_hash_line(out, certificate.issuer()),
            Print::Ext => print_ext(request, certificate, out, io),
            Print::OcspId => ocsp_id(certificate, out),
            Print::OcspUri => {
                for uri in ocsp_uris(certificate) {
                    out.extend(uri);
                    out.push(b'\n');
                }
            }
            Print::Purpose => purposes(certificate, out),
            Print::Pubkey => {
                let spki = certificate.subject_public_key_info();
                out.extend_from_slice(oxi_ssl::pem::encode("PUBLIC KEY", spki).as_bytes());
            }
            Print::Modulus => {
                out.extend_from_slice(b"Modulus=");
                match certificate.public_key() {
                    Ok(PublicKey::Rsa(key) | PublicKey::RsaPss { key, .. }) => {
                        let modulus = key.n();
                        let start = modulus.iter().position(|&b| b != 0).unwrap_or(0);
                        let hex = upper_hex(&modulus[start..], "");
                        // Hex digits without a leading zero, as BN_print
                        // writes them.
                        let skip = usize::from(hex.first() == Some(&b'0') && hex.len() > 1);
                        out.extend_from_slice(&hex[skip..]);
                    }
                    _ => out.extend_from_slice(b"No modulus for this public key type"),
                }
                out.push(b'\n');
            }
            Print::CheckEnd => {
                let seconds = request.checkend.unwrap_or(0);
                let end = unix_of(&certificate.validity().not_after.date_time());
                if end <= now().saturating_add(seconds) {
                    out.extend_from_slice(b"Certificate will expire\n");
                    code = 1;
                } else {
                    out.extend_from_slice(b"Certificate will not expire\n");
                }
            }
        }
    }
    code |= self_check(request, certificate, aux, out, io)?;
    Ok(code)
}

/// Whether the key is an EC key on a curve oxi-ssl does not compute on,
/// which the oracle loads and oxi-ssl prints from its octets.
fn curve_only(certificate: &Certificate) -> bool {
    certtext::unsupported_curve(certificate.subject_public_key_info())
}

fn hash(digest: Digest, data: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(digest);
    hasher.update(data);
    let mut out = vec![0; digest.output_len()];
    let _ = hasher.finalize_into(&mut out);
    out
}

fn upper_hex(bytes: &[u8], separator: &str) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(separator)
        .into_bytes()
}

/// A serial number as `-serial` prints it: upper-case hex of its octets,
/// `00` for zero, a `-` before a negative one's magnitude.
fn serial_hex(bytes: &[u8]) -> Vec<u8> {
    let negative = bytes.first().is_some_and(|first| first & 0x80 != 0);
    let mut value = bytes.to_vec();
    if negative {
        for byte in &mut value {
            *byte = !*byte;
        }
        increment(&mut value);
    }
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let mut text: Vec<u8> = if negative { b"-".to_vec() } else { Vec::new() };
    if start == value.len() {
        text.extend_from_slice(b"00");
    }
    text.extend(upper_hex(&value[start..], ""));
    text
}

fn hash_line(out: &mut Vec<u8>, value: u32) {
    out.extend(format!("{value:08x}\n").into_bytes());
}

/// The old-style hash of a name: the MD5 hash of its DER, the first four
/// octets read little-endian. `rehash -old` names links by it too.
pub(crate) fn old_name_hash(name: &Name) -> u32 {
    let digest = hash(Digest::Md5, &name.to_der());
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
}

fn old_hash_line(out: &mut Vec<u8>, name: &Name) {
    hash_line(out, old_name_hash(name));
}

/// The email addresses of the subject's emailAddress attributes that are
/// IA5Strings, as the oracle takes them, then of the subjectAltName.
fn emails(certificate: &Certificate) -> Vec<Vec<u8>> {
    let email = oxi_ssl::x509::name::attribute::EMAIL_ADDRESS;
    let mut found: Vec<Vec<u8>> = certificate
        .subject()
        .attributes()
        .filter(|attribute| *attribute.oid() == email)
        .filter_map(|attribute| match attribute.value() {
            AttributeValue::Ia5(text) => Some(text.as_bytes().to_vec()),
            _ => None,
        })
        .collect();
    if let Some(names) = alt_names(certificate) {
        let mut reader = Reader::new(&names);
        while let Ok(element) = reader.read_element() {
            if element.tag() == Tag::context(1) && !element.contents().contains(&0) {
                found.push(element.contents().to_vec());
            }
        }
    }
    found.dedup();
    found
}

/// `-ext`: the named extensions, in the certificate's order. 4.1.1 takes
/// short names alone there, as written: a long name or a number names
/// nothing.
fn print_ext(request: &Request<'_>, certificate: &Certificate, out: &mut Vec<u8>, io: &mut Io<'_>) {
    let names: Vec<ObjectIdentifier> = request
        .ext
        .unwrap_or_default()
        .split(|&byte| byte == b',')
        .filter_map(|name| {
            let name = std::str::from_utf8(name).ok()?;
            object_by_name(name)
                .filter(|oid| object_name(oid).is_some_and(|(short, _)| short == name))
        })
        .collect();
    let mut printed = false;
    for extension in certificate.extensions() {
        if names.contains(extension.oid()) {
            certtext::extension(out, extension, 0, request.certopt.unknown);
            printed = true;
        }
    }
    if !printed {
        say!(io.stderr, "No extensions in certificate");
    }
}

/// What `-ocspid` prints before the subject's hash.
const OCSP_SUBJECT_LABEL: &[u8] = b"        Subject OCSP hash: ";

fn ocsp_id(certificate: &Certificate, out: &mut Vec<u8>) {
    let subject = hash(Digest::Sha1, &certificate.subject().to_der());
    let key = Reader::new(certificate.subject_public_key_info())
        .read_sequence()
        .and_then(|mut fields| {
            fields.read_element()?;
            fields.read_element()
        })
        .map(|bits| hash(Digest::Sha1, bits.contents().get(1..).unwrap_or_default()))
        .unwrap_or_default();
    out.extend_from_slice(OCSP_SUBJECT_LABEL);
    out.extend(upper_hex(&subject, ""));
    out.extend_from_slice(b"\n        Public key OCSP hash: ");
    out.extend(upper_hex(&key, ""));
    out.push(b'\n');
}

fn ocsp_uris(certificate: &Certificate) -> Vec<Vec<u8>> {
    let ocsp = ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.48.1");
    let mut found = Vec::new();
    let Some(extension) = certificate
        .extensions()
        .iter()
        .find(|e| e.oid().to_string() == "1.3.6.1.5.5.7.1.1")
    else {
        return found;
    };
    let Ok(mut list) = Reader::new(extension.value()).read_sequence() else {
        return found;
    };
    while let Ok(mut description) = list.read_sequence() {
        let Ok(method) = description.read::<ObjectIdentifier>() else {
            break;
        };
        if let Ok(location) = description.read_element()
            && method == ocsp
            && location.tag() == Tag::context(6)
        {
            found.push(location.contents().to_vec());
        }
    }
    found
}

/// `-purpose`: how the certificate suits each purpose, as an end entity
/// and as a CA, in the oracle's order and words.
fn purposes(certificate: &Certificate, out: &mut Vec<u8>) {
    use oxi_ssl::x509::{Purpose, PurposeFit};
    const PURPOSES: [(Purpose, &str); 10] = [
        (Purpose::SslClient, "SSL client"),
        (Purpose::SslServer, "SSL server"),
        (Purpose::NsSslServer, "Netscape SSL server"),
        (Purpose::SmimeSign, "S/MIME signing"),
        (Purpose::SmimeEncrypt, "S/MIME encryption"),
        (Purpose::CrlSign, "CRL signing"),
        (Purpose::Any, "Any Purpose"),
        (Purpose::OcspHelper, "OCSP helper"),
        (Purpose::TimestampSign, "Time Stamp signing"),
        (Purpose::CodeSign, "Code signing"),
    ];
    out.extend_from_slice(b"Certificate purposes:\n");
    for (purpose, name) in PURPOSES {
        for (as_ca, suffix) in [(false, ""), (true, " CA")] {
            let answer = match purpose.check(certificate, as_ca) {
                PurposeFit::Yes => "Yes".to_string(),
                PurposeFit::No => "No".to_string(),
                other => format!("Yes (WARNING code={})", other.code()),
            };
            out.extend(format!("{name}{suffix} : {answer}\n").into_bytes());
        }
    }
}

/// One identity check: the option's value, the word its result line
/// starts with, and the verification error a mismatch is.
struct IdentityCheck<'a> {
    value: &'a [u8],
    label: &'static str,
    error: &'static str,
    identity: Option<ReferenceIdentity>,
}

/// The oracle's self-check after printing: trust settings that reject the
/// certificate, then the identities `-checkhost`, `-checkemail` and
/// `-checkip` name. Only the first failure prints its verification error.
fn self_check(
    request: &Request<'_>,
    certificate: &Certificate,
    aux: Option<&[u8]>,
    out: &mut Vec<u8>,
    io: &mut Io<'_>,
) -> Result<u8, Stop> {
    let mut checks = Vec::new();
    if let Some(value) = request.checkhost {
        let identity = std::str::from_utf8(value)
            .ok()
            .and_then(|t| ReferenceIdentity::dns(t).ok());
        checks.push(IdentityCheck {
            value,
            label: "Hostname",
            error: "hostname mismatch",
            identity,
        });
    }
    if let Some(value) = request.checkemail {
        let identity = std::str::from_utf8(value)
            .ok()
            .and_then(|t| ReferenceIdentity::email(t).ok());
        checks.push(IdentityCheck {
            value,
            label: "Email",
            error: "email address mismatch",
            identity,
        });
    }
    if let Some(value) = request.checkip {
        let identity = std::str::from_utf8(value)
            .ok()
            .and_then(|t| ReferenceIdentity::ip(t).ok());
        if identity.is_none() {
            say!(io.stderr, "Invalid IP address: ", value);
            return Err(Stop(1));
        }
        checks.push(IdentityCheck {
            value,
            label: "IP",
            error: "IP address mismatch",
            identity,
        });
    }
    let any = ObjectIdentifier::from_dotted("2.5.29.37.0");
    let settings = aux.and_then(TrustSettings::decode).unwrap_or_default();
    let rejected = settings.reject.contains(&any)
        || (!settings.trust.is_empty() && !settings.trust.contains(&any));
    let matches: Vec<bool> = checks
        .iter()
        .map(|check| {
            check
                .identity
                .clone()
                .is_some_and(|identity| identity_matches(certificate, identity))
        })
        .collect();
    let first_error = if rejected {
        Some("certificate rejected")
    } else {
        checks
            .iter()
            .zip(&matches)
            .find(|(_, matched)| !**matched)
            .map(|(check, _)| check.error)
    };
    if let Some(error) = first_error {
        out.extend(format!("Certificate may not verify: error {error}\n").into_bytes());
        if rejected {
            out.extend_from_slice(b"Ignoring certificate rejection error\n");
        }
    }
    let mut code = 0;
    // Verification stops at the first failure, so the checks after a
    // failed one print nothing.
    let shown = matches
        .iter()
        .position(|matched| !matched)
        .map_or(checks.len(), |at| at + 1);
    let shown = if rejected { checks.len() } else { shown };
    for (check, matched) in checks.iter().zip(matches).take(shown) {
        out.extend_from_slice(check.label.as_bytes());
        out.push(b' ');
        out.extend_from_slice(check.value);
        if matched {
            out.extend_from_slice(b" does match certificate\n");
        } else {
            out.extend_from_slice(b" does NOT match certificate\n");
            code = 1;
        }
    }
    Ok(code)
}

/// Whether `identity` matches the certificate, checked by verifying it as
/// its own trust anchor with nothing else checked.
fn identity_matches(certificate: &Certificate, identity: ReferenceIdentity) -> bool {
    use oxi_ssl::x509::{Continuation, TrustStore, VerifyErrorKind, VerifyEvent, VerifyOptions};
    let mut store = TrustStore::new();
    let _ = store.add_ca_file_contents(certificate.to_pem().as_bytes());
    let mut options = VerifyOptions::new(certificate.validity().not_before.date_time());
    options.partial_chain = true;
    options.no_check_time = true;
    options.ignore_critical = true;
    options.identities.push(identity);
    let report =
        oxi_ssl::x509::verify_report(certificate, &[], &store, &options, Continuation::Verify);
    !report.events().iter().any(|event| {
        matches!(event, VerifyEvent::Failed(error) if matches!(
            error.kind(),
            VerifyErrorKind::HostnameMismatch
                | VerifyErrorKind::EmailMismatch
                | VerifyErrorKind::IpAddressMismatch
        ))
    })
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    const FILES: &str = "../../rust/app-cases/files";

    fn file(path: &str) -> String {
        format!("{FILES}/{path}")
    }

    #[test]
    fn ca_create_serial_writes_the_serial_it_used() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-x509-serial-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let serial = dir.join("ca.srl");
        let _ = std::fs::remove_file(&serial);
        let serial_name = serial.display().to_string();
        let (code, out, err) = run(
            &[
                "x509",
                "-req",
                "-in",
                &file("x509/leaf.csr"),
                "-CA",
                &file("x509/ca.pem"),
                "-CAkey",
                &file("keys/ED25519.pem"),
                "-CAserial",
                &serial_name,
                "-CAcreateserial",
                "-noout",
                "-serial",
            ],
            b"",
        );
        let written = std::fs::read_to_string(&serial).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, format!("serial={}", written), "{err}");
        assert!(written.len() > 30, "{written}");
    }

    #[test]
    fn serial_numbers_and_md5_the_library_refuses() {
        let new = |extra: &[&str]| {
            let key = file(if extra.contains(&"-md5") {
                "keys/RSA.pem"
            } else {
                "keys/ED25519.pem"
            });
            let mut args = vec!["x509", "-new", "-key", &key, "-subj", "/CN=s", "-noout"];
            args.extend(extra);
            run(&args, b"")
        };
        let long = "99999999999999999999999999999999999999999999999999";
        let twenty = "0x7f02030405060708090a0b0c0d0e0f1011121314";
        let twenty_one = "0x8002030405060708090a0b0c0d0e0f1011121314";
        for (serial, said) in [
            (long, "at most 20 octets"),
            (twenty_one, "at most 20 octets"),
            ("0", "positive"),
            ("-5", "positive"),
        ] {
            let (code, out, err) = new(&["-set_serial", serial]);
            let want = format!("x509: Serial number must be {said}: {serial}\n");
            assert_eq!((code, out.as_str(), err.as_str()), (1, "", want.as_str()));
        }
        let (code, _, err) = new(&["-set_serial", twenty]);
        assert_eq!((code, err.as_str()), (0, ""));
        let (code, out, err) = new(&["-set_serial", "1", "-md5"]);
        assert_eq!((code, out.as_str(), err.as_str()), (1, "", ""));
        let (code, _, err) = new(&["-set_serial", "1", "-sha256"]);
        assert_eq!((code, err.as_str()), (0, ""));
    }

    #[test]
    fn days_count_from_now() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or(0);
        let (code, out, err) = run(
            &[
                "x509",
                "-new",
                "-key",
                &file("keys/ED25519.pem"),
                "-subj",
                "/CN=days",
                "-days",
                "10",
                "-noout",
                "-enddate",
            ],
            b"",
        );
        assert_eq!(code, 0, "{err}");
        let expected: Vec<String> = (0..3)
            .filter_map(|late| oxi_ssl::x509::date_time_from_unix(now + 10 * 86_400 + late).ok())
            .map(|time| {
                format!(
                    "notAfter={}\n",
                    crate::certtext::date(&time, crate::certtext::DateFormat::Rfc822)
                )
            })
            .collect();
        assert!(expected.contains(&out), "{out} not in {expected:?}");
    }

    /// What `x509 ARGS` prints, with the fixture folder's paths in place
    /// of `@` prefixes.
    fn x509(args: &[&str]) -> (u8, String, String) {
        let owned: Vec<String> = args
            .iter()
            .map(|arg| match arg.strip_prefix('@') {
                Some(path) => file(path),
                None => (*arg).to_string(),
            })
            .collect();
        let mut all = vec!["x509"];
        all.extend(owned.iter().map(String::as_str));
        run(&all, b"")
    }

    #[test]
    fn ext_takes_short_names_alone() {
        let found = "X509v3 Subject Alternative Name: \n    DNS:ca.example\n";
        let none = "No extensions in certificate\n";
        for (names, out, err) in [
            ("subjectAltName", found, ""),
            ("2.5.29.17", "", none),
            ("X509v3 Subject Alternative Name", "", none),
            ("bogus,subjectAltName,2.5.29.19", found, ""),
        ] {
            let printed = x509(&["-in", "@x509/ca.pem", "-noout", "-ext", names]);
            assert_eq!(printed, (0, out.to_string(), err.to_string()), "{names}");
        }
    }

    // The corpus's rand normalizer takes a stream of eight or two hex
    // digits for random output, so these values, the oracle's, are checked
    // here.
    #[test]
    fn hashes_and_the_next_serial_are_the_oracles() {
        let (code, out, err) = x509(&[
            "-in",
            "@verify/leaf.pem",
            "-noout",
            "-subject_hash",
            "-issuer_hash",
            "-subject_hash_old",
            "-issuer_hash_old",
            "-next_serial",
        ]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, "a7fa75d5\ne999ac23\n28a5c615\nb6d83937\n03\n");
        assert_eq!(
            x509(&["-in", "@verify/leaf.pem", "-noout", "-hash"]).1,
            "a7fa75d5\n"
        );
    }

    #[test]
    fn a_ca_names_itself_as_the_issuer_and_lends_its_alternative_names() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-x509-ca-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ca = dir.join("ca.pem").display().to_string();
        let ext = dir.join("e.cnf");
        let written = std::fs::write(
            &ext,
            "[ca]\nbasicConstraints = CA:TRUE\nsubjectAltName = DNS:ca.example\n[e]\nissuerAltName = issuer:copy\n",
        );
        assert!(written.is_ok(), "{written:?}");
        let ext = ext.display().to_string();
        let (code, _, err) = x509(&[
            "-new",
            "-key",
            "@keys/ED25519.pem",
            "-subj",
            "/CN=sub",
            "-set_issuer",
            "/CN=above",
            "-extfile",
            &ext,
            "-extensions",
            "ca",
            "-out",
            &ca,
        ]);
        assert_eq!(code, 0, "{err}");
        let (code, out, err) = x509(&[
            "-req",
            "-in",
            "@x509/leaf.csr",
            "-CA",
            &ca,
            "-CAkey",
            "@keys/ED25519.pem",
            "-set_serial",
            "7",
            "-extfile",
            &ext,
            "-extensions",
            "e",
            "-noout",
            "-issuer",
            "-ext",
            "issuerAltName",
        ]);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "issuer=CN=sub\nX509v3 Issuer Alternative Name: \n    DNS:ca.example\n"
        );
    }

    #[test]
    fn a_bad_date_is_named_when_signing() {
        let (code, _, err) = x509(&[
            "-new",
            "-key",
            "@keys/ED25519.pem",
            "-subj",
            "/CN=d",
            "-not_before",
            "bad",
        ]);
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "start date is invalid, it should be \"today\" or have format [CC]YYMMDDHHMMSSZ\n"
            )
        );
        let (code, _, err) = x509(&[
            "-new",
            "-key",
            "@keys/ED25519.pem",
            "-subj",
            "/CN=d",
            "-not_after",
            "2026",
        ]);
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "end date is invalid, it should be \"today\" or have format [CC]YYMMDDHHMMSSZ\n"
            )
        );
    }

    #[test]
    fn email_copy_takes_the_subjects_address() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-x509-copy-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ext = dir.join("e.cnf");
        let written = std::fs::write(&ext, "[e]\nsubjectAltName = email:copy, DNS:x.example\n");
        assert!(written.is_ok(), "{written:?}");
        let ext = ext.display().to_string();
        let (code, out, err) = x509(&[
            "-req",
            "-in",
            "@x509/leaf.csr",
            "-CA",
            "@x509/ca.pem",
            "-CAkey",
            "@keys/ED25519.pem",
            "-set_serial",
            "7",
            "-extfile",
            &ext,
            "-extensions",
            "e",
            "-noout",
            "-ext",
            "subjectAltName",
        ]);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "X509v3 Subject Alternative Name: \n    email:leaf@x.example, DNS:x.example\n"
        );
    }

    /// A certificate, request or serial file past 16 MiB holds nothing,
    /// where the oracle reads a long file to its end, finding what this one
    /// starts with, and `/dev/zero` until its first bytes fail or without
    /// end; stdin past the bound holds nothing too, and each read stops at
    /// the bound.
    #[test]
    fn long_inputs_hold_nothing() {
        use crate::keys::file::flood::{self, TAKEN};

        let ca = file("x509/ca.pem");
        let csr = file("x509/leaf.csr");
        let key = file("keys/ED25519.pem");
        let signed = "Certificate request self-signature ok\nsubject=C=US, O=oxi-ssl, CN=leaf, emailAddress=leaf@x.example\n";
        let check = |ca_in: &str, csr_in: &str, serial_in: &str| {
            let runs = [
                (
                    vec!["x509", "-in", ca_in, "-noout"],
                    format!("Could not find or decode certificate from {ca_in}\n"),
                ),
                (
                    vec![
                        "x509",
                        "-in",
                        &ca,
                        "-CA",
                        ca_in,
                        "-CAkey",
                        &key,
                        "-set_serial",
                        "1",
                        "-noout",
                    ],
                    format!("Could not find or decode CA certificate from {ca_in}\n"),
                ),
                (
                    vec!["x509", "-req", "-in", csr_in, "-signkey", &key, "-noout"],
                    format!(
                        "error: unable to load certificate request input from file '{csr_in}'\n"
                    ),
                ),
                (
                    vec![
                        "x509",
                        "-req",
                        "-in",
                        &csr,
                        "-CA",
                        &ca,
                        "-CAkey",
                        &key,
                        "-CAserial",
                        serial_in,
                        "-noout",
                    ],
                    format!("{signed}Unable to load number from {serial_in}\n"),
                ),
            ];
            for (args, err) in runs {
                let (code, _, said) = run(&args, b"");
                assert_eq!((code, said), (1, err), "{args:?}");
            }
        };
        let big_ca = flood::oversized("x509-ca", &std::fs::read(&ca).expect("fixture"));
        let big_csr = flood::oversized("x509-csr", &std::fs::read(&csr).expect("fixture"));
        let big_serial = flood::oversized("x509-serial", b"02\n");
        check(&big_ca.name(), &big_csr.name(), &big_serial.name());
        #[cfg(unix)]
        check("/dev/zero", "/dev/zero", "/dev/zero");
        for (args, err) in [
            (
                &["x509", "-noout"][..],
                "Could not find or decode certificate from <stdin>\n",
            ),
            (
                &["x509", "-req", "-signkey", &key, "-noout"],
                "error: unable to load certificate request input from file '(null)'\n",
            ),
        ] {
            let (code, out, said, taken) = flood::run(args);
            assert_eq!(
                (code, out.as_str(), said.as_str()),
                (1, "", err),
                "{args:?}"
            );
            assert!(taken <= TAKEN, "{taken} bytes of stdin taken");
        }
    }
}
