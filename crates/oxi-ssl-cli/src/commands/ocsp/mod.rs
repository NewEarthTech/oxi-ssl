//! `ocsp`: build, send, read, print and verify OCSP requests and
//! responses, and answer them from a CA's index (openssl-ocsp(1)).
//!
//! Options act where they stand, as the oracle's do: `-issuer` and `-cert`
//! load their files, `-cert` and `-serial` add a CertID under the issuer
//! and digest given before them, and `-url`, `-header`, `-rmd` and `-rcid`
//! are checked. Then a responder loads its signer, other certificates, key,
//! CAs and index, and a client its signer. One request is built from the
//! CertIDs (a nonce added unless `-no_nonce`), or read with `-reqin`, and
//! signed with `-signer`; it is printed and written, then answered from the
//! index, sent over HTTP (`http.rs`), or replaced by `-respin`'s response.
//! A client checks the nonce and verifies the response, trying again with
//! the `-issuer` certificates when the first try fails, and prints each
//! CertID's status. With `-port`, or `-url` and `-index`, the command is
//! a server instead (`serve.rs`).
//!
//! Every behavior below that no document names comes from running both
//! oracles (docs/research/cli-ocsp.md). The provider options are read as
//! ADR 0012 places them (`Providers::take`). Under a `-propquery` that
//! matches none of the default provider's decoders, no certificate or key
//! file opens and the CA files trust nothing, so a response's signer does
//! not chain; under one that matches none of its algorithms, no digest
//! option is known and nothing is signed. An `https` responder is
//! reached over TLS, through a proxy in a `CONNECT` tunnel. Not here: the
//! PKCS #12 forms of the certificate options; and `-x509_strict`, the
//! Suite B modes and `-allow_proxy_certs`, which `verify` lacks too.

pub mod index;
mod serve;
#[cfg(test)]
mod tests;

use std::time::Duration;

use oxi_ssl::asn1::{DateTime, Integer, Writer};
use oxi_ssl::hash::Algorithm as Digest;
use oxi_ssl::ocsp::{
    BasicResponse, CertId, CertStatus, Error as OcspError, NonceCheck, OcspRequest, OcspResponse,
    RequestBuilder, Responder, ResponseStatus, StatusCheck, VerifyOptions, check_nonce,
    default_signature_algorithm, ocsp_signing_anchors, print_request, print_response,
};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl::x509::name::NameFlags;
use oxi_ssl::x509::{Certificate, Purpose, SerialNumber, SignatureAlgorithm, TrustStore};

use self::index::{Index, Lookup};
use super::params::{self, Providers};
use super::usage_error;
use crate::Io;
use crate::certtext::{self, DateFormat, TextOptions};
use crate::http::{Post, Proxy, Url, split_host};
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{
    Access, KeySource, Output, Reported, create_output, read_file_capped, read_file_or_empty,
};
use crate::keys::pass;
use crate::opts::{self, Entry, ParseError, Spec, Token, Value};
use crate::verification::{self, Stop, StoreError, Trust, VALIDATION, Validation, join};

pub(super) const SPEC: Spec = Spec {
    command: "ocsp",
    usage: "[options]",
    entries: &ENTRIES,
};

const GENERAL: [Entry; 9] = [
    Entry::Section("General options"),
    Entry::flag("help", "Display this summary"),
    Entry::flag(
        "ignore_err",
        "Ignore error on OCSP request or response and continue running",
    ),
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
    Entry::flag("no-CAfile", "Do not load the default certificates file"),
    Entry::flag(
        "no-CApath",
        "Do not load certificates from the default certificates directory",
    ),
    Entry::flag(
        "no-CAstore",
        "Do not load certificates from the default certificates store",
    ),
];

const RESPONDER: [Entry; 23] = [
    Entry::Section("Responder options"),
    Entry::opt(
        "timeout",
        Value::Positive,
        "Connection timeout (in seconds) to the OCSP responder",
    ),
    Entry::flag(
        "resp_no_certs",
        "Don't include any certificates in response",
    ),
    Entry::opt("multi", Value::Positive, "run multiple responder processes"),
    Entry::flag(
        "no_certs",
        "Don't include any certificates in signed request",
    ),
    Entry::flag(
        "badsig",
        "Corrupt last byte of loaded OCSP response signature (for test)",
    ),
    Entry::opt("CA", Value::InFile, "CA certificates"),
    Entry::opt(
        "nmin",
        Value::Positive,
        "Number of minutes before next update",
    ),
    Entry::opt(
        "nrequest",
        Value::Positive,
        "Number of requests to accept (default unlimited)",
    ),
    Entry::opt("reqin", Value::Str, "File with the DER-encoded request"),
    Entry::opt(
        "signer",
        Value::InFile,
        "Certificate to sign OCSP request with",
    ),
    Entry::opt(
        "sign_other",
        Value::InFile,
        "Additional certificates to include in signed request",
    ),
    Entry::opt("index", Value::InFile, "Certificate status index file"),
    Entry::opt(
        "ndays",
        Value::Positive,
        "Number of days before next update",
    ),
    Entry::opt(
        "rsigner",
        Value::InFile,
        "Responder certificate to sign responses with",
    ),
    Entry::opt(
        "rkey",
        Value::InFile,
        "Responder key to sign responses with",
    ),
    Entry::opt("passin", Value::Str, "Responder key pass phrase source"),
    Entry::opt(
        "rother",
        Value::InFile,
        "Other certificates to include in response",
    ),
    Entry::opt(
        "rmd",
        Value::Str,
        "Digest Algorithm to use in signature of OCSP response",
    ),
    Entry::opt(
        "rsigopt",
        Value::Str,
        "OCSP response signature parameter in n:v form",
    ),
    Entry::opt("header", Value::Str, "key=value header to add"),
    Entry::opt(
        "rcid",
        Value::Str,
        "Use specified algorithm for cert id in response",
    ),
    Entry::flag("", "Any supported digest algorithm (sha1,sha256, ... )"),
];

const CLIENT: [Entry; 35] = [
    Entry::Section("Client options"),
    Entry::opt("url", Value::Str, "Responder URL"),
    Entry::opt("host", Value::Str, "TCP/IP hostname:port to connect to"),
    Entry::opt("port", Value::NonNegative, "Port to run responder on"),
    Entry::opt("path", Value::Str, "Path to use in OCSP request"),
    Entry::opt(
        "proxy",
        Value::Str,
        "[http[s]://]host[:port][/path] of HTTP(S) proxy to use; path is ignored",
    ),
    Entry::opt(
        "no_proxy",
        Value::Str,
        "List of addresses of servers not to use HTTP(S) proxy for",
    ),
    Entry::Note("Default from environment variable 'no_proxy', else 'NO_PROXY', else none"),
    Entry::opt("out", Value::OutFile, "Output filename"),
    Entry::flag("noverify", "Don't verify response at all"),
    Entry::flag("nonce", "Add OCSP nonce to request"),
    Entry::flag("no_nonce", "Don't add OCSP nonce to request"),
    Entry::flag("no_signature_verify", "Don't check signature on response"),
    Entry::flag(
        "resp_key_id",
        "Identify response by signing certificate key ID",
    ),
    Entry::flag("no_cert_verify", "Don't check signing certificate"),
    Entry::flag("text", "Print text form of request and response"),
    Entry::flag("req_text", "Print text form of request"),
    Entry::flag("resp_text", "Print text form of response"),
    Entry::flag("no_chain", "Don't chain verify response"),
    Entry::flag(
        "no_cert_checks",
        "Don't do additional checks on signing certificate",
    ),
    Entry::flag(
        "no_explicit",
        "Do not explicitly check the chain, just verify the root",
    ),
    Entry::flag("trust_other", "Don't verify additional certificates"),
    Entry::flag(
        "no_intern",
        "Don't search certificates contained in response for signer",
    ),
    Entry::opt("respin", Value::Str, "File with the DER-encoded response"),
    Entry::opt("VAfile", Value::InFile, "Validator certificates file"),
    Entry::opt(
        "verify_other",
        Value::InFile,
        "Additional certificates to search for signer",
    ),
    Entry::opt(
        "cert",
        Value::InFile,
        "Certificate to check; may be given multiple times",
    ),
    Entry::opt(
        "serial",
        Value::Str,
        "Serial number to check; may be given multiple times",
    ),
    Entry::opt(
        "validity_period",
        Value::ULong,
        "Maximum validity discrepancy in seconds",
    ),
    Entry::opt(
        "signkey",
        Value::Str,
        "Private key to sign OCSP request with",
    ),
    Entry::opt(
        "reqout",
        Value::Str,
        "Output file for the DER-encoded request",
    ),
    Entry::opt(
        "respout",
        Value::Str,
        "Output file for the DER-encoded response",
    ),
    Entry::opt("issuer", Value::InFile, "Issuer certificate"),
    Entry::opt(
        "status_age",
        Value::Positive,
        "Maximum status age in seconds",
    ),
    Entry::Section("Validation options"),
];

/// The provider options, which ADR 0012 places (`Providers::take`).
const PROVIDERS: [Entry; 5] = [
    Entry::Section("Provider options"),
    params::PROVIDER_PATH,
    params::PROVIDER,
    params::PROVPARAM,
    params::PROPQUERY,
];

const ENTRIES: [Entry; 98] = join(&[&GENERAL, &RESPONDER, &CLIENT, &VALIDATION, &PROVIDERS]);

/// The nonce options: none given, `-nonce`, or `-no_nonce`, the last given
/// winning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nonce {
    Default,
    Force,
    Off,
}

/// A command line, read.
struct Settings<'a> {
    out: Option<&'a [u8]>,
    ignore_err: bool,
    trust: Trust<'a>,
    validation: Validation,
    digest: Digest,
    issuer: Option<Certificate>,
    issuers: Vec<Certificate>,
    ids: Vec<(Vec<u8>, CertId)>,
    no_certs: bool,
    signer: Option<&'a [u8]>,
    signkey: Option<&'a [u8]>,
    sign_other: Option<&'a [u8]>,
    nonce: Nonce,
    req_text: bool,
    resp_text: bool,
    reqout: Option<&'a [u8]>,
    respout: Option<&'a [u8]>,
    reqin: Option<&'a [u8]>,
    respin: Option<&'a [u8]>,
    url: Option<Url>,
    host: Option<&'a [u8]>,
    path: Option<&'a [u8]>,
    port: Option<i64>,
    proxy: Option<&'a [u8]>,
    no_proxy: Option<&'a [u8]>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    timeout: Option<u64>,
    noverify: bool,
    flags: Flags,
    verify_other: Option<&'a [u8]>,
    validity_period: u64,
    status_age: Option<u64>,
    index: Option<&'a [u8]>,
    ca: Option<&'a [u8]>,
    rsigner: Option<&'a [u8]>,
    rkey: Option<&'a [u8]>,
    passin: Option<&'a [u8]>,
    rother: Option<&'a [u8]>,
    rmd: Option<Digest>,
    rsigopts: Vec<&'a [u8]>,
    rcid: Option<Digest>,
    resp_no_certs: bool,
    resp_key_id: bool,
    badsig: bool,
    nmin: Option<u64>,
    ndays: Option<u64>,
    nrequest: Option<u64>,
    multi: Option<u64>,
    /// How certificate and key files read: the last `-propquery` may match
    /// no decoder, and the base provider alone reads few keys.
    codecs: KeyCodecs,
    /// The providers loaded so far, as the oracle loads them while it
    /// reads its options, and the last `-propquery`.
    providers: Providers,
    /// Whether no algorithm of the default provider can be fetched, as
    /// far as the options read so far say, and the `-rmd` given, which
    /// the oracle fetches once the options are read.
    no_algorithms: bool,
    rmd_name: Option<&'a [u8]>,
    /// The digest option given since the last `-cert` or `-serial`, as
    /// written, which one after it must use.
    unused_digest: Option<&'a [u8]>,
}

/// The verification flags, each as its option names it.
#[derive(Clone, Copy, Debug, Default)]
struct Flags {
    no_signature_verify: bool,
    no_cert_verify: bool,
    no_chain: bool,
    no_cert_checks: bool,
    no_explicit: bool,
    trust_other: bool,
    no_intern: bool,
}

/// Runs `ocsp`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match run_inner(args, None, io) {
        Ok(code) | Err(Stop(code)) => code,
    }
}

/// [`run`], a server answering on `listener`, which the caller bound: a
/// test's own port, so no other program can take it in between.
#[cfg(test)]
fn run_on(args: &[Vec<u8>], listener: std::net::TcpListener, io: &mut Io<'_>) -> u8 {
    match run_inner(args, Some(listener), io) {
        Ok(code) | Err(Stop(code)) => code,
    }
}

fn run_inner(
    args: &[Vec<u8>],
    listener: Option<std::net::TcpListener>,
    io: &mut Io<'_>,
) -> Result<u8, Stop> {
    let settings = parse(args, io)?;
    let serving = settings.index.is_some() && settings.listen_port().is_some();
    if settings.ids.is_empty() && settings.reqin.is_none() && settings.respin.is_none() && !serving
    {
        return Err(Stop(usage_error(
            "ocsp",
            &SPEC,
            &ParseError::Incomplete,
            io,
        )));
    }
    let responder = match settings.index {
        Some(file) => Some(ResponderFiles::load(&settings, file, io)?),
        None => None,
    };
    let signer = settings.load_signer(io)?;
    let responder = match responder {
        Some(files) if serving => return Ok(serve::serve(&settings, files, listener, io)),
        other => other,
    };
    let request = settings.request(signer.as_ref(), io)?;
    // The oracle opens the output once the request is read or made.
    let mut out = create_output(settings.out, Access::Public, None, io).map_err(|_| Stop(1))?;
    if let Some(request) = &request {
        if settings.req_text {
            emit(&mut out, &request_text(request, settings.keys()), io)?;
        }
        if let Some(file) = settings.reqout {
            write_file(file, request.to_der(), io)?;
        }
    }
    let response = if let Some(responder) = &responder {
        let Some(request) = &request else {
            return Ok(0);
        };
        match responder.answer(&settings, request, io) {
            Ok((response, _)) => response,
            Err(_) => return Err(Stop(1)),
        }
    } else if let Some(post) = settings.post(io)? {
        let Some(request) = &request else {
            return Ok(0);
        };
        // Both oracles read the response as part of the exchange, so one
        // that is no OCSPResponse is an error querying the responder; a
        // server that does not speak TLS is named first.
        let sent = post.send(request.to_der());
        match &sent {
            Err(crate::http::ClientError::NotTls) => say!(
                io.stderr,
                "The server does not support (a suitable version of) TLS"
            ),
            Err(crate::http::ClientError::TunnelRefused(why)) => {
                say!(io.stderr, b"ocsp: HTTP CONNECT failed, ", why);
            }
            Err(crate::http::ClientError::TunnelSilent) => {
                say!(io.stderr, "ocsp: HTTP CONNECT timed out");
            }
            _ => {}
        }
        match sent.ok().and_then(|der| OcspResponse::from_der(&der).ok()) {
            Some(response) => response,
            None => {
                say!(io.stderr, "Error querying OCSP responder");
                return Err(Stop(1));
            }
        }
    } else if let Some(file) = settings.respin {
        read_response(&read_file(file, io)?, io)?
    } else {
        return Ok(0);
    };
    if let Some(file) = settings.respout {
        write_file(file, response.to_der(), io)?;
    }
    if response.status() != ResponseStatus::Successful {
        if settings.ignore_err {
            say!(io.stderr, "Error parsing response");
        }
        emit(&mut out, &responder_error(response.status()), io)?;
        return Err(Stop(1));
    }
    if settings.resp_text {
        emit(&mut out, &response_text(&response, settings.keys()), io)?;
    }
    if responder.is_some() {
        return Ok(0);
    }
    let Ok(basic) = response.basic() else {
        say!(io.stderr, "Error parsing response");
        return Err(Stop(1));
    };
    client_checks(&settings, request.as_ref(), basic, &mut out, io)
}

/// What a client does with a response it holds: loads the trust, checks
/// the nonce, verifies, and prints each status. Returns the exit code.
fn client_checks(
    settings: &Settings<'_>,
    request: Option<&OcspRequest>,
    basic: &BasicResponse,
    out: &mut Output<'_>,
    io: &mut Io<'_>,
) -> Result<u8, Stop> {
    let (mut store, mut anchors) = settings.trust_store(io)?;
    if !settings.codecs.decodable() {
        // The CA files load, and their certificates, whose keys no decoder
        // reads, anchor nothing.
        (store, anchors) = (TrustStore::new(), Vec::new());
    }
    let others = match settings.verify_other {
        Some(file) => settings.certificates(file, "validator certificates", io)?,
        None => Vec::new(),
    };
    let now = verification::now();
    let mut code = 0;
    if !settings.noverify {
        if let Some(request) = request {
            match check_nonce(request, basic) {
                Err(_) => {
                    say!(io.stderr, "Nonce Verify error");
                    return Err(Stop(1));
                }
                Ok(NonceCheck::RequestOnly) => {
                    say!(io.stderr, "WARNING: no nonce in response");
                }
                Ok(_) => {}
            }
        }
        // The base provider alone loads no signer's key to check with.
        let verified = !settings.codecs.base_alone()
            && (basic
                .verify(&store, &settings.verify_options(&others, &anchors, now))
                .is_ok()
                || (!settings.issuers.is_empty()
                    && basic
                        .verify(
                            &store,
                            &settings.verify_options(&settings.issuers, &anchors, now),
                        )
                        .is_ok()));
        if verified {
            say!(io.stderr, "Response verify OK");
        } else {
            say!(io.stderr, "Response Verify Failure");
            code = 1;
        }
    }
    let time = verification::time_at(now)?;
    let (lines, missing) = settings.statuses(basic, time);
    emit(out, &lines, io)?;
    Ok(if missing { 1 } else { code })
}

impl<'a> Settings<'a> {
    /// Whether certificates' public keys load to be printed: not under
    /// the base provider alone.
    fn keys(&self) -> bool {
        !self.codecs.base_alone()
    }

    /// The port a server listens on: `-port`'s, else `-url`'s.
    fn listen_port(&self) -> Option<u16> {
        match (self.port, &self.url) {
            // The oracle keeps the low 16 bits of the number given.
            (Some(port), _) => Some((port & 0xffff) as u16),
            (None, Some(url)) => Some(url.port),
            (None, None) => None,
        }
    }

    /// The path options of a verification at `now`, the purpose
    /// `ocsphelper` unless `-purpose` or `-verify_name` named one.
    fn verify_options<'o>(
        &self,
        others: &'o [Certificate],
        anchors: &'o [Certificate],
        now: i64,
    ) -> VerifyOptions<'o> {
        let mut path = self.validation.options_at(now);
        if path.purpose.is_none() {
            path.purpose = Some(Purpose::OcspHelper);
        }
        let mut options = VerifyOptions::new(path.time);
        options.path = path;
        options.other_certificates = others;
        options.ocsp_signing_anchors = anchors;
        let flags = self.flags;
        options.trust_other = flags.trust_other;
        options.no_intern = flags.no_intern;
        options.no_signature_verify = flags.no_signature_verify;
        options.no_cert_verify = flags.no_cert_verify;
        options.no_chain = flags.no_chain;
        options.no_cert_checks = flags.no_cert_checks;
        options.no_explicit = flags.no_explicit;
        options
    }

    /// The trust store and the roots trusted for OCSP signing, or the
    /// oracle's message for a `-CAfile` or `-CAstore` that does not load.
    fn trust_store(&self, io: &mut Io<'_>) -> Result<(TrustStore, Vec<Certificate>), Stop> {
        let store = match self.trust.load() {
            Ok(store) => store,
            Err(StoreError::CaFile(name)) => {
                say!(io.stderr, "Error loading file ", name);
                return Err(Stop(1));
            }
            Err(StoreError::CaStore(name)) => {
                say!(io.stderr, "Error loading store URI ", name);
                return Err(Stop(1));
            }
        };
        let anchors = self
            .trust
            .ca_file
            .and_then(|name| read_file_capped(&opts::path(name)).ok())
            .and_then(|text| ocsp_signing_anchors(&text).ok())
            .unwrap_or_default();
        Ok((store, anchors))
    }

    /// The `-signer` certificate, its `-signkey` key, and `-sign_other`'s
    /// certificates.
    fn load_signer(&self, io: &mut Io<'_>) -> Result<Option<Signer>, Stop> {
        let Some(file) = self.signer else {
            return Ok(None);
        };
        let certificate = self
            .first_certificate(file, "signer certificate", io)
            .inspect_err(|_| {
                say!(io.stderr, "Error loading signer certificate");
            })?;
        let others = match self.sign_other {
            Some(file) => self.certificates(file, "signer certificates", io)?,
            None => Vec::new(),
        };
        let key = self.private_key(self.signkey.unwrap_or(file), "signer private key", io)?;
        Ok(Some(Signer {
            certificate,
            others,
            key,
        }))
    }

    fn private_key(&self, file: &[u8], what: &str, io: &mut Io<'_>) -> Result<PrivateKey, Stop> {
        let passphrases = pass::fetch("ocsp", self.passin, None, pass::PASSWORD_FAILURE, io)
            .map_err(|Reported| Stop(1))?;
        let source = KeySource {
            path: Some(file),
            format: None,
            description: None,
            passphrase: passphrases.input.as_deref().map(Vec::as_slice),
        };
        source
            .private_key_as(what, &self.codecs, io)
            .map_err(|Reported| Stop(1))
    }

    /// The request: built from the CertIDs, or read with `-reqin`, its
    /// nonce added and signed as the options say.
    fn request(
        &self,
        signer: Option<&Signer>,
        io: &mut Io<'_>,
    ) -> Result<Option<OcspRequest>, Stop> {
        let (builder, add_nonce) = if !self.ids.is_empty() {
            let mut builder = RequestBuilder::new();
            for (_, id) in &self.ids {
                builder = builder.cert_id(id.clone());
            }
            (builder, self.nonce != Nonce::Off)
        } else if let Some(file) = self.reqin {
            let bytes = read_file(file, io)?;
            let Ok(request) = OcspRequest::from_der(&bytes) else {
                say!(io.stderr, "Error reading OCSP request");
                return Err(Stop(1));
            };
            if self.nonce != Nonce::Force && signer.is_none() {
                return Ok(Some(request));
            }
            let mut builder = RequestBuilder::new();
            for single in request.requests() {
                builder = builder.request(single.clone());
            }
            for extension in request.extensions() {
                builder = builder.extension(extension.clone());
            }
            (builder, self.nonce == Nonce::Force)
        } else {
            return Ok(None);
        };
        let builder = if add_nonce {
            builder.random_nonce(&mut SystemRng).map_err(|_| Stop(1))?
        } else {
            builder
        };
        let built = match signer {
            None => builder.build(),
            Some(signer) => {
                let mut certificates = Vec::new();
                if !self.no_certs {
                    certificates.push(signer.certificate.clone());
                    certificates.extend(signer.others.iter().cloned());
                }
                // Without the default provider's algorithms the signature
                // does not start.
                let algorithm = if self.no_algorithms {
                    Err(OcspError::UnsupportedAlgorithm)
                } else {
                    default_signature_algorithm(&signer.key, None)
                };
                algorithm.and_then(|algorithm| {
                    builder.sign(
                        &signer.certificate,
                        &signer.key,
                        &algorithm,
                        &certificates,
                        &mut SystemRng,
                    )
                })
            }
        };
        built.map(Some).map_err(|_| {
            say!(
                io.stderr,
                if signer.is_some() {
                    "Error signing OCSP request"
                } else {
                    "Error Creating OCSP request"
                }
            );
            Stop(1)
        })
    }

    /// Where a client sends its request, if `-url` or `-host` says.
    fn post(&self, io: &mut Io<'_>) -> Result<Option<Exchange>, Stop> {
        let tls = self.url.as_ref().is_some_and(|url| url.tls);
        let (host, port, path, host_header) = if let Some(url) = &self.url {
            (
                url.host.clone(),
                url.port,
                url.path.clone(),
                url.host_header(),
            )
        } else if let Some(value) = self.host {
            let text = String::from_utf8_lossy(value).into_owned();
            let Some((host, port)) = split_host(&text, 80) else {
                say!(io.stderr, "Error querying OCSP responder");
                return Err(Stop(1));
            };
            let path = self.path.map_or_else(
                || "/".to_string(),
                |p| String::from_utf8_lossy(p).into_owned(),
            );
            (host, port, path, text)
        } else {
            return Ok(None);
        };
        let proxy = if tls {
            Proxy::https(self.proxy, self.no_proxy)
        } else {
            Proxy::new(self.proxy, self.no_proxy)
        }
        .for_host(&host);
        Ok(Some(Exchange {
            tls,
            host,
            port,
            path,
            host_header,
            headers: self.headers.clone(),
            proxy,
            timeout: self.timeout.map(Duration::from_secs),
        }))
    }

    /// The status lines for each CertID asked about, as both oracles print
    /// them, each window checked against `now`, and whether the response
    /// lacks any, which fails the command as it does the oracles.
    fn statuses(&self, basic: &BasicResponse, now: DateTime) -> (Vec<u8>, bool) {
        let mut missing = false;
        let mut check = StatusCheck::new(now);
        check.validity_period = self.validity_period;
        check.max_age = self.status_age;
        let mut out = Vec::new();
        for (name, id) in &self.ids {
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            let Some(single) = basic.find(id) else {
                out.extend_from_slice(b"ERROR: No Status found.\n");
                missing = true;
                continue;
            };
            if single.check_validity(&check).is_err() {
                out.extend_from_slice(b"WARNING: Status times invalid.\n");
            }
            let word = match single.cert_status() {
                CertStatus::Good => "good",
                CertStatus::Revoked { .. } => "revoked",
                CertStatus::Unknown => "unknown",
            };
            out.extend_from_slice(format!("{word}\n").as_bytes());
            let date = |time: DateTime| certtext::date(&time, DateFormat::default());
            out.extend_from_slice(
                format!("\tThis Update: {}\n", date(single.this_update())).as_bytes(),
            );
            if let Some(next) = single.next_update() {
                out.extend_from_slice(format!("\tNext Update: {}\n", date(next)).as_bytes());
            }
            if let CertStatus::Revoked { time, reason } = single.cert_status() {
                if let Some(reason) = reason {
                    out.extend_from_slice(format!("\tReason: {}\n", reason.name()).as_bytes());
                }
                out.extend_from_slice(format!("\tRevocation Time: {}\n", date(*time)).as_bytes());
            }
        }
        (out, missing)
    }
}

/// Where and how a client posts its request: a [`Post`] that owns its
/// parts.
struct Exchange {
    /// Whether the responder speaks TLS: an `https` URL.
    tls: bool,
    host: String,
    port: u16,
    path: String,
    host_header: String,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    proxy: Option<(String, u16)>,
    timeout: Option<Duration>,
}

impl Exchange {
    fn send(&self, body: &[u8]) -> Result<Vec<u8>, crate::http::ClientError> {
        let post = Post {
            host: &self.host,
            port: self.port,
            path: &self.path,
            host_header: &self.host_header,
            headers: &self.headers,
            proxy: self.proxy.clone(),
            timeout: self.timeout,
        };
        if self.tls {
            post.send_tls(body)
        } else {
            post.send(body)
        }
    }
}

/// A request signer.
struct Signer {
    certificate: Certificate,
    others: Vec<Certificate>,
    key: PrivateKey,
}

/// What `-index` loads: the signer, its key, the certificates a response
/// carries, the CAs and the index.
pub struct ResponderFiles {
    signer: Certificate,
    key: PrivateKey,
    others: Vec<Certificate>,
    cas: Vec<Certificate>,
    index: Index,
    index_file: Vec<u8>,
    /// What responses are signed with.
    algorithm: Signing,
}

/// How a responder signs.
#[derive(Clone, Debug)]
enum Signing {
    /// Under this algorithm, deterministically or not.
    Ready(SignatureAlgorithm, bool),
    /// Not at all: every answer is an internal error.
    Unusable,
    /// Not at all, after saying the oracle's `parameter error` line for
    /// this `-rsigopt` with each answer.
    BadOption(Vec<u8>),
}

impl ResponderFiles {
    /// Loads them in the oracle's order: `-rsigner`, `-rother`, `-rkey`,
    /// `-CA`, then the index.
    fn load(settings: &Settings<'_>, index_file: &[u8], io: &mut Io<'_>) -> Result<Self, Stop> {
        let Some(rsigner) = settings.rsigner else {
            return Err(Stop(usage_error(
                "ocsp",
                &SPEC,
                &ParseError::Incomplete,
                io,
            )));
        };
        let signer = settings
            .first_certificate(rsigner, "responder certificate", io)
            .inspect_err(|_| {
                say!(io.stderr, "Error loading responder certificate");
            })?;
        let others = match settings.rother {
            Some(file) => settings.certificates(file, "responder other certificates", io)?,
            None => Vec::new(),
        };
        let key = settings.private_key(
            settings.rkey.unwrap_or(rsigner),
            "responder private key",
            io,
        )?;
        let Some(ca) = settings.ca else {
            say!(
                io.stderr,
                "No filename or uri specified for loading\n CA certificates"
            );
            return Err(Stop(1));
        };
        let cas = settings.certificates(ca, "CA certificates", io)?;
        let index = load_index(index_file, io)?;
        let algorithm = settings.signature_algorithm(&key);
        Ok(Self {
            signer,
            key,
            others,
            cas,
            index,
            index_file: index_file.to_vec(),
            algorithm,
        })
    }

    /// The response to `request` at the clock's time, and whether it came
    /// from the index (`false` for an internal error, which a signing
    /// failure or a revocation date that does not read gives, as with the
    /// oracle). The index's notes go to stderr.
    ///
    /// # Errors
    ///
    /// When the key is not the signer's, and when even the internal
    /// error's response cannot be made.
    fn answer(
        &self,
        settings: &Settings<'_>,
        request: &OcspRequest,
        io: &mut Io<'_>,
    ) -> Result<(OcspResponse, bool), OcspError> {
        // The oracle fails to sign with a key that is not the signer's,
        // says so only in its error stack, and answers nothing.
        if self.signer.public_key().ok().as_ref() != Some(&self.key.public_key()) {
            return Err(OcspError::KeyMismatch);
        }
        let internal = || Ok((OcspResponse::error(ResponseStatus::InternalError)?, false));
        let Ok(now) = verification::time_at(verification::now()) else {
            return internal();
        };
        let Ok(mut responder) = Responder::new(&self.cas, &self.signer, &self.key) else {
            return internal();
        };
        // Without the default provider's algorithms the signature does not
        // start, and every answer is an internal error.
        if settings.no_algorithms {
            return internal();
        }
        let (algorithm, deterministic) = match &self.algorithm {
            Signing::Ready(algorithm, deterministic) => (algorithm.clone(), *deterministic),
            Signing::Unusable => return internal(),
            Signing::BadOption(sigopt) => {
                say!(io.stderr, "parameter error \"", sigopt, "\"");
                return internal();
            }
        };
        responder = responder.algorithm(algorithm);
        let mut carried = Vec::new();
        if !settings.resp_no_certs {
            carried.push(self.signer.clone());
            carried.extend(self.others.iter().cloned());
        }
        responder = responder.certificates(carried);
        if settings.resp_key_id {
            responder = responder.by_key();
        }
        if let Some(digest) = settings.rcid {
            responder = responder.cert_id_digest(digest);
        }
        let minutes = settings.nmin.unwrap_or(0) + settings.ndays.unwrap_or(0) * 24 * 60;
        if settings.nmin.is_some() || settings.ndays.is_some() {
            responder = responder.next_update_after(minutes * 60);
        }
        if settings.badsig {
            responder = responder.bad_signature();
        }
        let lookup = Lookup::new(&self.index);
        let response = if deterministic {
            responder.respond_deterministic(request, &lookup, now)
        } else {
            responder.respond(request, &lookup, now, &mut SystemRng)
        };
        let notes = lookup.into_notes();
        for line in &notes.lines {
            say!(io.stderr, line);
        }
        match response {
            Ok(response) if notes.bad_date.is_none() => Ok((response, true)),
            _ => internal(),
        }
    }

    /// Reads the index again when its file changed, for `-multi`.
    fn reload(&mut self) {
        if let Ok(bytes) = read_file_or_empty(&opts::path(&self.index_file))
            && let Ok(index) = Index::parse(&bytes)
        {
            self.index = index;
        }
    }
}

impl Settings<'_> {
    /// The algorithm a response is signed with, and whether to sign
    /// deterministically: the key's default, or `-rmd` and `-rsigopt`'s.
    /// The key cannot sign with a digest when it takes none (EdDSA,
    /// ML-DSA, SLH-DSA) or when the digest does not fit (SHAKE), nor with
    /// an `-rsigopt` its algorithm does not take; the oracle answers each
    /// request with an internal error then.
    fn signature_algorithm(&self, key: &PrivateKey) -> Signing {
        use oxi_ssl::pkcs::KeyAlgorithm;
        let algorithm = key.algorithm();
        for sigopt in &self.rsigopts {
            let (name, _) = crate::keys::split_pkeyopt(sigopt);
            let fits = match name {
                b"nonce-type" => algorithm == KeyAlgorithm::Ec,
                b"deterministic" => {
                    matches!(algorithm, KeyAlgorithm::MlDsa(_) | KeyAlgorithm::SlhDsa(_))
                }
                b"rsa_padding_mode" | b"rsa_pss_saltlen" | b"rsa_mgf1_md" => {
                    matches!(algorithm, KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss)
                }
                _ => false,
            };
            if !fits {
                return Signing::BadOption(sigopt.to_vec());
            }
        }
        let hashless = matches!(
            algorithm,
            KeyAlgorithm::Ed25519
                | KeyAlgorithm::Ed448
                | KeyAlgorithm::MlDsa(_)
                | KeyAlgorithm::SlhDsa(_)
        );
        if self.rmd.is_some() && hashless {
            return Signing::Unusable;
        }
        if self.rmd.is_none() && self.rsigopts.is_empty() {
            return default_signature_algorithm(key, None).map_or(Signing::Unusable, |algorithm| {
                Signing::Ready(algorithm, false)
            });
        }
        match super::x509::signature_algorithm(key, self.rmd, &self.rsigopts) {
            Ok((algorithm, deterministic)) => Signing::Ready(algorithm, deterministic),
            Err(super::x509::Unsigned::Parameter(sigopt)) => Signing::BadOption(sigopt.to_vec()),
            Err(super::x509::Unsigned::Silent) => Signing::Unusable,
        }
    }
}

/// An `-index` file, or the oracle's messages.
fn load_index(file: &[u8], io: &mut Io<'_>) -> Result<Index, Stop> {
    // A folder, and a file past 16 MiB, are an empty index, as the oracle
    // finds no entry in them.
    let parsed = read_file_or_empty(&opts::path(file))
        .map_err(|_| None)
        .and_then(|bytes| Index::parse(&bytes).map_err(|error| error.line()));
    parsed.map_err(|line| {
        if let Some(line) = line {
            say!(io.stderr, line);
        }
        say!(
            io.stderr,
            "Problem with index file: ",
            file,
            " (could not load/parse file)"
        );
        Stop(1)
    })
}

impl Settings<'_> {
    /// The certificates of `file`, named `what` in the messages, read as
    /// the oracle's file store reads them: not at all under a `-propquery`
    /// that matches no decoder.
    fn certificates(
        &self,
        file: &[u8],
        what: &str,
        io: &mut Io<'_>,
    ) -> Result<Vec<Certificate>, Stop> {
        if !self.codecs.decodable() {
            return Err(Stop(verification::unfetched(file, what, io).0));
        }
        super::pkcs12::store::certificates(file, what, io)
    }

    /// The first certificate of `file`, as [`Settings::certificates`]
    /// reads it.
    fn first_certificate(
        &self,
        file: &[u8],
        what: &str,
        io: &mut Io<'_>,
    ) -> Result<Certificate, Stop> {
        self.certificates(file, what, io)
            .map(|mut found| found.swap_remove(0))
    }

    /// The digest `name` names, fetched where it stands: none under a
    /// `-propquery` that matches no algorithm.
    fn digest_named(&self, name: &[u8]) -> Option<Digest> {
        std::str::from_utf8(name)
            .ok()
            .and_then(Digest::from_name)
            .filter(|_| !self.no_algorithms)
    }
}

/// The first element of a `-reqin` or `-respin` file, all of it both
/// oracles read: what follows the request or response is left unread, as
/// no signature covers it. Bytes that start no element are given whole, for
/// the parser to refuse. A folder, and a file past 16 MiB, hold no request
/// or response ([`read_file_or_empty`]).
fn read_file(file: &[u8], io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
    let mut bytes = read_file_or_empty(&opts::path(file)).map_err(|error| {
        say!(
            io.stderr,
            "Can't open \"",
            file,
            "\" for reading, ",
            super::strerror(&error)
        );
        Stop(1)
    })?;
    if let Ok((_, first)) = oxi_ssl::asn1::ber_to_der_prefix(&bytes, &[], bytes.len()) {
        bytes.truncate(first);
    }
    Ok(bytes)
}

/// A response read from DER, or the oracle's message.
fn read_response(bytes: &[u8], io: &mut Io<'_>) -> Result<OcspResponse, Stop> {
    OcspResponse::from_der(bytes).map_err(|_| {
        say!(io.stderr, "Error reading OCSP response");
        Stop(1)
    })
}

/// Writes `-reqout` or `-respout`.
fn write_file(file: &[u8], bytes: &[u8], io: &mut Io<'_>) -> Result<(), Stop> {
    let mut output = create_output(Some(file), Access::Public, None, io).map_err(|_| Stop(1))?;
    output.write_all(bytes, io.stdout).map_err(|_| Stop(1))
}

/// Writes to `-out` or stdout.
fn emit(out: &mut Output<'_>, bytes: &[u8], io: &mut Io<'_>) -> Result<(), Stop> {
    out.write_all(bytes, io.stdout).map_err(|_| Stop(1))
}

/// `Responder Error: NAME (CODE)`.
fn responder_error(status: ResponseStatus) -> Vec<u8> {
    format!("Responder Error: {} ({})\n", status.name(), status.code()).into_bytes()
}

/// The text of a certificate a request or response carries: `x509 -text`,
/// then its PEM. Its public key prints only when `keys` load.
fn certificate_text(out: &mut Vec<u8>, certificate: &Certificate, keys: bool) {
    let options = TextOptions {
        names: NameFlags::DEFAULT,
        dates: DateFormat::default(),
        certopt: certtext::CertOpt::default(),
        aux: None,
        keys,
    };
    out.extend(certtext::certificate(certificate, &options));
    out.extend_from_slice(certificate.to_pem().as_bytes());
}

/// `-req_text`. The certificates' public keys print only when `keys`
/// load: under the base provider alone none does.
fn request_text(request: &OcspRequest, keys: bool) -> Vec<u8> {
    let mut out = print_request(request);
    if let Some(signature) = request.signature() {
        for certificate in signature.certificates() {
            certificate_text(&mut out, certificate, keys);
        }
    }
    out
}

/// `-resp_text`, the certificates' public keys printed when `keys` load,
/// as [`request_text`] prints them.
pub(crate) fn response_text(response: &OcspResponse, keys: bool) -> Vec<u8> {
    let mut out = print_response(response);
    if let Ok(basic) = response.basic() {
        for certificate in basic.certificates() {
            certificate_text(&mut out, certificate, keys);
        }
    }
    out
}

/// The serial number `-serial` gives: decimal, or hex after `0x`, either
/// after `-` for a negative one, of any length.
fn parse_serial(text: &[u8]) -> Option<SerialNumber> {
    let (negative, digits) = match text.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (radix, digits) = match digits
        .strip_prefix(b"0x")
        .or_else(|| digits.strip_prefix(b"0X"))
    {
        Some(hex) => (16u32, hex),
        None => (10, digits),
    };
    if digits.is_empty() {
        return None;
    }
    let mut magnitude: Vec<u8> = vec![0];
    for &digit in digits {
        let value = char::from(digit).to_digit(radix)?;
        let mut carry = value;
        for byte in magnitude.iter_mut().rev() {
            let next = u32::from(*byte) * radix + carry;
            *byte = (next & 0xff) as u8;
            carry = next >> 8;
        }
        while carry > 0 {
            magnitude.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut writer = Writer::new();
    writer.unsigned_integer(&magnitude);
    let der = writer.into_vec();
    let mut contents = der.get(2..)?.to_vec();
    if negative && contents.iter().any(|&byte| byte != 0) {
        for byte in &mut contents {
            *byte = !*byte;
        }
        for byte in contents.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        while contents.len() > 1 && contents[0] == 0xff && contents[1] & 0x80 != 0 {
            contents.remove(0);
        }
    }
    Integer::new(&contents).ok().map(SerialNumber::from_integer)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<Settings<'a>, Stop> {
    let mut settings = Settings {
        out: None,
        ignore_err: false,
        trust: Trust::default(),
        validation: Validation::new()?,
        digest: Digest::Sha1,
        issuer: None,
        issuers: Vec::new(),
        ids: Vec::new(),
        no_certs: false,
        signer: None,
        signkey: None,
        sign_other: None,
        nonce: Nonce::Default,
        req_text: false,
        resp_text: false,
        reqout: None,
        respout: None,
        reqin: None,
        respin: None,
        url: None,
        host: None,
        path: None,
        port: None,
        proxy: None,
        no_proxy: None,
        headers: Vec::new(),
        timeout: None,
        noverify: false,
        flags: Flags::default(),
        verify_other: None,
        validity_period: 300,
        status_age: None,
        index: None,
        ca: None,
        rsigner: None,
        rkey: None,
        passin: None,
        rother: None,
        rmd: None,
        rsigopts: Vec::new(),
        rcid: None,
        resp_no_certs: false,
        resp_key_id: false,
        badsig: false,
        nmin: None,
        ndays: None,
        nrequest: None,
        multi: None,
        codecs: KeyCodecs::default(),
        providers: Providers::default(),
        no_algorithms: false,
        rmd_name: None,
        unused_digest: None,
    };
    let usage = |error: &ParseError, io: &mut Io<'_>| Stop(usage_error("ocsp", &SPEC, error, io));
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        match token {
            Ok(Token::Opt(opt, value)) => {
                let value = value.unwrap_or_default();
                if !settings
                    .providers
                    .take("ocsp", opt.name, value, io)
                    .map_err(Stop)?
                {
                    option(&mut settings, opt.name, value, io)?;
                } else {
                    if opt.name == "propquery" {
                        settings.codecs.propquery(value);
                    }
                    settings.no_algorithms = !settings.providers.fetch();
                    settings.codecs.providers(&settings.providers);
                }
            }
            // A digest serves the -cert and -serial after it, so a second
            // before them is refused, as is an unknown option.
            Ok(Token::Unlisted(name)) => {
                if let Some(digest) = settings.unused_digest {
                    return Err(usage(
                        &ParseError::MultipleDigests(digest.to_vec(), name.to_vec()),
                        io,
                    ));
                }
                let Some(digest) = settings.digest_named(name) else {
                    return Err(usage(&ParseError::UnknownDigest(name.to_vec()), io));
                };
                settings.digest = digest;
                settings.unused_digest = Some(name);
            }
            Err(error) => return Err(usage(&error, io)),
        }
    }
    if let Some(param) = parser.params().first() {
        let error = match settings.unused_digest {
            Some(digest) => ParseError::ExtraUnknown(digest.to_vec(), param.to_vec()),
            None => ParseError::Extra(param.to_vec()),
        };
        return Err(usage(&error, io));
    }
    if settings.unused_digest.is_some() {
        return Err(usage(
            &ParseError::Usage("Digest must be before -cert or -serial"),
            io,
        ));
    }
    // The last -rmd is fetched once the options are read, under the last
    // -propquery.
    if let Some(name) = settings.rmd_name {
        let digest = std::str::from_utf8(name).ok().and_then(Digest::from_name);
        match digest {
            Some(digest) if !settings.no_algorithms => settings.rmd = Some(digest),
            _ => {
                say!(io.stderr, "ocsp: Unknown option or message digest: ", name);
                return Err(Stop(1));
            }
        }
    }
    Ok(settings)
}

/// Acts on one option where it stands on the command line.
fn option<'a>(
    settings: &mut Settings<'a>,
    name: &'static str,
    value: &'a [u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    if settings.validation.option("ocsp", name, value, io)? || settings.trust.option(name, value) {
        return Ok(());
    }
    let number = || u64::try_from(verification::number(value)).unwrap_or(0);
    match name {
        "out" => settings.out = Some(value),
        "ignore_err" => settings.ignore_err = true,
        "timeout" => settings.timeout = Some(number()),
        "resp_no_certs" => settings.resp_no_certs = true,
        "multi" => settings.multi = Some(number()),
        "no_certs" => settings.no_certs = true,
        "badsig" => settings.badsig = true,
        "CA" => settings.ca = Some(value),
        "nmin" => settings.nmin = Some(number()),
        "nrequest" => settings.nrequest = Some(number()),
        "reqin" => settings.reqin = Some(value),
        "signer" => settings.signer = Some(value),
        "sign_other" => settings.sign_other = Some(value),
        "index" => settings.index = Some(value),
        "ndays" => settings.ndays = Some(number()),
        "rsigner" => settings.rsigner = Some(value),
        "rkey" => settings.rkey = Some(value),
        "passin" => settings.passin = Some(value),
        "rother" => settings.rother = Some(value),
        "rmd" => settings.rmd_name = Some(value),
        "rsigopt" => settings.rsigopts.push(value),
        "header" => {
            let Some(at) = value.iter().position(|&byte| byte == b'=') else {
                say!(io.stderr, "Missing = in header key=value");
                return Err(Stop(usage_error(
                    "ocsp",
                    &SPEC,
                    &ParseError::Incomplete,
                    io,
                )));
            };
            settings
                .headers
                .push((value[..at].to_vec(), value[at + 1..].to_vec()));
        }
        "rcid" => {
            let Some(digest) = settings.digest_named(value) else {
                return Err(Stop(usage_error(
                    "ocsp",
                    &SPEC,
                    &ParseError::UnknownDigest(value.to_vec()),
                    io,
                )));
            };
            settings.rcid = Some(digest);
        }
        "url" => {
            let Some(url) = Url::parse(value) else {
                say!(io.stderr, "ocsp Error parsing -url argument");
                return Err(Stop(1));
            };
            settings.url = Some(url);
        }
        "host" => settings.host = Some(value),
        "port" => settings.port = Some(verification::number(value)),
        "path" => settings.path = Some(value),
        "proxy" => settings.proxy = Some(value),
        "no_proxy" => settings.no_proxy = Some(value),
        "noverify" => settings.noverify = true,
        "nonce" => settings.nonce = Nonce::Force,
        "no_nonce" => settings.nonce = Nonce::Off,
        "no_signature_verify" => settings.flags.no_signature_verify = true,
        "resp_key_id" => settings.resp_key_id = true,
        "no_cert_verify" => settings.flags.no_cert_verify = true,
        "text" => {
            settings.req_text = true;
            settings.resp_text = true;
        }
        "req_text" => settings.req_text = true,
        "resp_text" => settings.resp_text = true,
        "no_chain" => settings.flags.no_chain = true,
        "no_cert_checks" => settings.flags.no_cert_checks = true,
        "no_explicit" => settings.flags.no_explicit = true,
        "trust_other" => settings.flags.trust_other = true,
        "no_intern" => settings.flags.no_intern = true,
        "respin" => settings.respin = Some(value),
        "VAfile" => {
            settings.verify_other = Some(value);
            settings.flags.trust_other = true;
        }
        "verify_other" => settings.verify_other = Some(value),
        "cert" => {
            let Some(issuer) = settings.issuer.clone() else {
                say!(io.stderr, "No issuer certificate specified");
                return Err(Stop(1));
            };
            let certificate = settings.first_certificate(value, "certificate", io)?;
            if settings.codecs.base_alone() {
                return Err(creating(io));
            }
            let id = CertId::for_certificate(settings.digest, &certificate, &issuer)
                .map_err(|_| creating(io))?;
            settings.ids.push((value.to_vec(), id));
            settings.unused_digest = None;
        }
        "serial" => {
            let Some(issuer) = settings.issuer.clone() else {
                say!(io.stderr, "No issuer certificate specified");
                return Err(Stop(1));
            };
            let Some(serial) = parse_serial(value) else {
                say!(io.stderr, "Error converting serial number ", value);
                return Err(Stop(1));
            };
            if settings.codecs.base_alone() {
                return Err(creating(io));
            }
            let id = CertId::new(settings.digest, &issuer, &serial).map_err(|_| creating(io))?;
            settings.ids.push((value.to_vec(), id));
            settings.unused_digest = None;
        }
        "validity_period" => settings.validity_period = opts::ulong(value).unwrap_or(0),
        "signkey" => settings.signkey = Some(value),
        "reqout" => settings.reqout = Some(value),
        "respout" => settings.respout = Some(value),
        "issuer" => {
            let certificate = settings.first_certificate(value, "issuer certificate", io)?;
            settings.issuers.push(certificate.clone());
            settings.issuer = Some(certificate);
        }
        "status_age" => settings.status_age = Some(number()),
        _ => {}
    }
    Ok(())
}

/// "Error Creating OCSP request", for a CertID the digest cannot make: one
/// the base provider alone has no digest for, too, as the oracle fetches
/// it from the default provider whatever the `-propquery`.
fn creating(io: &mut Io<'_>) -> Stop {
    say!(io.stderr, "Error Creating OCSP request");
    Stop(1)
}
