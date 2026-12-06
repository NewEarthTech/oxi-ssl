//! `s_server`: a TLS server over TCP (openssl-s_server(1)).
//!
//! The command reads its options as the oracle does, sets the server up
//! in the oracle's order (the protocol flags, the pre-shared key, the
//! passphrase, the key and certificate, the chain, the second identity
//! for `-servername`, the CRLs, the `SSL_CONF` lists, ALPN, the trust
//! store, the key log), listens, and serves one connection at a time: the
//! handshake, the lines `-brief` or the full output prints, and then the
//! client's data to stdout and stdin to the client, an echo of reversed
//! lines with `-rev`, or a status page with `-www`. `-naccept N` ends it
//! after N connections.
//!
//! What the TLS library does not expose is left out and listed in
//! docs/research/cli-s-client-server.md: the session block's random
//! fields, renegotiation, the session cache counters, and stateful
//! tickets.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::mpsc;

use oxi_ssl::rand::SystemRng;
use oxi_ssl::tls::{
    AntiReplay, CertifiedKey, ClientAuth, Connection, GroupKind, NamedGroup, ProtocolVersion,
    ServerConfig, SignatureScheme,
};
use oxi_ssl::x509::Purpose;
use oxi_ssl::x509::name::NameOptions;

use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::KeySource;
use crate::keys::pass;
use crate::net::address::{self, HostPort};
use crate::net::hello::{self, Offer};
use crate::net::input::{self, Event};
use crate::net::keylog::KeyLogFile;
use crate::net::link::{self, Link};
use crate::net::names;
use crate::net::options::{self, Settings, Tls};
use crate::net::summary;
use crate::net::verifier::{Checker, Detail, Verdict};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};
use crate::verification::{
    Stop, Trust, VALIDATION, Validation, certificates, join, load_certificates, load_crls,
    read_file, store_path,
};

const SPEC: Spec = Spec {
    command: "s_server",
    usage: "[options]",
    entries: &ENTRIES,
};

const HEAD: [Entry; 75] = [
    Entry::Section("General options"),
    Entry::flag("help", "Display this summary"),
    Entry::Section("Network options"),
    Entry::opt(
        "port",
        Value::Positive,
        "TCP/IP port to listen on for connections (default is 4433)",
    ),
    Entry::opt(
        "accept",
        Value::Str,
        "TCP/IP optional host and port to listen on for connections (default is *:4433)",
    ),
    Entry::Section("Identity options"),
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
        "Do not load certificates from the default certificates store URI",
    ),
    Entry::flag("nocert", "Don't use any certificates (Anon-DH)"),
    Entry::opt(
        "verify",
        Value::Positive,
        "Turn on peer certificate verification, set depth",
    ),
    Entry::opt(
        "Verify",
        Value::Positive,
        "Turn on peer certificate verification, must have a cert, set depth",
    ),
    Entry::opt(
        "nameopt",
        Value::Str,
        "Certificate subject/issuer name printing options",
    ),
    Entry::opt(
        "cert",
        Value::InFile,
        "Server certificate file to use; default server.pem",
    ),
    Entry::opt(
        "cert2",
        Value::InFile,
        "Certificate file to use for servername; default server2.pem",
    ),
    Entry::opt(
        "certform",
        Value::PemDer,
        "Server certificate file format (PEM/DER/P12); has no effect",
    ),
    Entry::opt(
        "cert_chain",
        Value::InFile,
        "Server certificate chain file in PEM format",
    ),
    Entry::opt(
        "key",
        Value::Str,
        "Private key file to use; default is -cert file or elseserver.pem",
    ),
    Entry::opt(
        "key2",
        Value::InFile,
        "-Private Key file to use for servername if not in -cert2",
    ),
    Entry::opt("keyform", Value::Format, "Key format (DER/PEM)"),
    Entry::opt(
        "pass",
        Value::Str,
        "Private key and cert file pass phrase source",
    ),
    Entry::opt(
        "servername",
        Value::Str,
        "Servername for HostName TLS extension",
    ),
    Entry::flag("crlf", "Convert LF from terminal into CRLF"),
    Entry::flag("quiet", "No server output"),
    Entry::flag("www", "Respond to a 'GET /' with a status page"),
    Entry::opt("CRL", Value::InFile, "CRL file to use"),
    Entry::opt(
        "CRLform",
        Value::PemDer,
        "CRL file format (PEM or DER); default PEM",
    ),
    Entry::flag(
        "verify_return_error",
        "Close connection on verification error",
    ),
    Entry::flag("verify_quiet", "No verify output except verify errors"),
    Entry::flag("ign_eof", "Ignore input EOF (default when -quiet)"),
    Entry::flag("no_ign_eof", "Do not ignore input EOF"),
    Entry::Section("Debug options"),
    Entry::flag(
        "brief",
        "Restrict output to brief summary of connection parameters",
    ),
    Entry::flag(
        "rev",
        "act as an echo server that sends back received text reversed",
    ),
    Entry::opt(
        "naccept",
        Value::Positive,
        "Terminate after #num connections",
    ),
    Entry::opt("keylogfile", Value::OutFile, "Write TLS secrets to file"),
    Entry::Section("Server identity options"),
    Entry::opt("psk_identity", Value::Str, "PSK identity to expect"),
    Entry::opt("psk_hint", Value::Str, "PSK identity hint to use"),
    Entry::opt("psk", Value::Str, "PSK in hex (without 0x)"),
    Entry::Section("Protocol and version options"),
    Entry::opt(
        "max_early_data",
        Value::NonNegative,
        "The maximum number of bytes of early data as advertised in tickets",
    ),
    Entry::flag("early_data", "Attempt to read early data"),
    Entry::opt(
        "num_tickets",
        Value::Int,
        "The number of (D)TLSv1.3 session tickets that a server will automatically issue",
    ),
    Entry::flag("anti_replay", "Switch on anti-replay protection (default)"),
    Entry::flag("no_anti_replay", "Switch off anti-replay protection"),
    Entry::flag("stateless", "Require TLSv1.3 cookies"),
    Entry::flag("tls1", "Just talk TLSv1"),
    Entry::flag("tls1_1", "Just talk TLSv1.1"),
    Entry::flag("tls1_2", "just talk TLSv1.2"),
    Entry::flag("tls1_3", "just talk TLSv1.3"),
    Entry::opt(
        "alpn",
        Value::Str,
        "Set the advertised protocols for the ALPN extension (comma-separated list)",
    ),
    Entry::Section("TLS/SSL options"),
    Entry::flag("no_ssl3", "Just disable SSLv3"),
    Entry::flag("no_tls1", "Just disable TLSv1"),
    Entry::flag("no_tls1_1", "Just disable TLSv1.1"),
    Entry::flag("no_tls1_2", "Just disable TLSv1.2"),
    Entry::flag("no_tls1_3", "Just disable TLSv1.3"),
    Entry::flag("no_ticket", "Disable use of TLS session tickets"),
    Entry::opt(
        "sigalgs",
        Value::Str,
        "Signature algorithms to support (colon-separated list)",
    ),
    Entry::opt(
        "groups",
        Value::Str,
        "Groups to advertise (colon-separated list)",
    ),
    Entry::opt(
        "curves",
        Value::Str,
        "Groups to advertise (colon-separated list)",
    ),
    Entry::opt(
        "cipher",
        Value::Str,
        "Specify (D)TLSv1.2 and below cipher list to be used",
    ),
    Entry::opt(
        "ciphersuites",
        Value::Str,
        "Specify (D)TLSv1.3 ciphersuites to be used",
    ),
    Entry::opt(
        "min_protocol",
        Value::Str,
        "Specify the minimum protocol version to be used",
    ),
    Entry::opt(
        "max_protocol",
        Value::Str,
        "Specify the maximum protocol version to be used",
    ),
    Entry::flag("no_middlebox", "Disable TLSv1.3 middlebox compat mode"),
    Entry::flag("no_etm", "Disable Encrypt-then-Mac extension"),
    Entry::flag("no_ems", "Disable Extended master secret extension"),
    Entry::flag(
        "allow_no_dhe_kex",
        "In TLSv1.3 allow non-(ec)dhe based key exchange on resumption",
    ),
    Entry::flag(
        "prefer_no_dhe_kex",
        "In TLSv1.3 prefer non-(ec)dhe over (ec)dhe-based key exchange on resumption",
    ),
    Entry::Section("Validation options"),
];

const ENTRIES: [Entry; 100] = join(&[&HEAD, &VALIDATION]);

/// How much the command prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Output {
    Full,
    Brief,
    Quiet,
}

/// An `s_server` command line.
struct Request<'a> {
    target: HostPort,
    cert: Option<&'a [u8]>,
    key: Option<&'a [u8]>,
    cert2: Option<&'a [u8]>,
    key2: Option<&'a [u8]>,
    cert_chain: Option<&'a [u8]>,
    keyform: Option<FileFormat>,
    pass: Option<&'a [u8]>,
    nocert: bool,
    servername: Option<&'a [u8]>,
    verify: Option<(i64, bool)>,
    names: NameOptions,
    trust: Trust<'a>,
    validation: Validation,
    crls: Vec<&'a [u8]>,
    return_error: bool,
    verify_quiet: bool,
    tls: Tls<'a>,
    psk_hint: Option<&'a [u8]>,
    crlf: bool,
    quiet: bool,
    brief: bool,
    www: bool,
    rev: bool,
    naccept: Option<i64>,
    early_data: bool,
    max_early_data: Option<i64>,
    num_tickets: Option<i64>,
    no_anti_replay: bool,
    stateless: bool,
    args: &'a [Vec<u8>],
}

impl Request<'_> {
    fn output(&self) -> Output {
        if self.quiet {
            Output::Quiet
        } else if self.brief {
            Output::Brief
        } else {
            Output::Full
        }
    }
}

/// Runs `s_server`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let request = match parse(args, io) {
        Ok(request) => request,
        Err(Stop(code)) => return code,
    };
    let setup = match prepare(&request, io) {
        Ok(setup) => setup,
        Err(Stop(code)) => return code,
    };
    serve(&request, &setup, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<Request<'a>, Stop> {
    let mut request = Request {
        target: HostPort {
            host: String::new(),
            port: address::DEFAULT_PORT.to_string(),
        },
        cert: None,
        key: None,
        cert2: None,
        key2: None,
        cert_chain: None,
        keyform: None,
        pass: None,
        nocert: false,
        servername: None,
        verify: None,
        names: NameOptions::new(),
        trust: Trust::default(),
        validation: Validation::new()?,
        crls: Vec::new(),
        return_error: false,
        verify_quiet: false,
        tls: Tls::default(),
        psk_hint: None,
        crlf: false,
        quiet: false,
        brief: false,
        www: false,
        rev: false,
        naccept: None,
        early_data: false,
        max_early_data: None,
        num_tickets: None,
        no_anti_replay: false,
        stateless: false,
        args,
    };
    let usage =
        |error: &ParseError, io: &mut Io<'_>| Stop(usage_error("s_server", &SPEC, error, io));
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
    if let Some(extra) = parser.params().first() {
        return Err(usage(&ParseError::Extra(extra.to_vec()), io));
    }
    Ok(request)
}

fn option<'a>(
    request: &mut Request<'a>,
    name: &'static str,
    value: &'a [u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    if request.validation.option("s_server", name, value, io)?
        || request.trust.option(name, value)
        || request.tls.option(name, value)
    {
        return Ok(());
    }
    let number = || crate::verification::number(value);
    match name {
        "port" => request.target.port = String::from_utf8_lossy(value).into_owned(),
        "accept" => {
            request.target = match HostPort::parse(value) {
                // A bare number is a port.
                Some(target) if !value.contains(&b':') => HostPort {
                    host: String::new(),
                    port: target.host,
                },
                Some(target) => target,
                None => request.target.clone(),
            };
        }
        "cert" => request.cert = Some(value),
        "key" => request.key = Some(value),
        "cert2" => request.cert2 = Some(value),
        "key2" => request.key2 = Some(value),
        "cert_chain" => request.cert_chain = Some(value),
        "keyform" => request.keyform = FileFormat::parse(value).ok(),
        "pass" => request.pass = Some(value),
        "nocert" => request.nocert = true,
        "servername" => request.servername = Some(value),
        "verify" | "Verify" => {
            let required = name == "Verify";
            request.verify = Some((number(), required));
            // Said as the option is read, unless -brief or -quiet came
            // before it.
            if !request.brief && !request.quiet {
                let must = if required {
                    ", must return a certificate"
                } else {
                    ""
                };
                say!(io.stderr, format!("verify depth is {}{must}", number()));
            }
        }
        "nameopt" => {
            std::str::from_utf8(value)
                .ok()
                .and_then(|text| request.names.push(text).ok())
                .ok_or(Stop(1))?;
        }
        "CRL" => request.crls.push(value),
        "verify_return_error" => request.return_error = true,
        "verify_quiet" => request.verify_quiet = true,
        "psk_hint" => request.psk_hint = Some(value),
        "crlf" => request.crlf = true,
        "quiet" => request.quiet = true,
        "brief" => request.brief = true,
        "www" => request.www = true,
        "rev" => request.rev = true,
        "naccept" => request.naccept = Some(number()),
        "early_data" => request.early_data = true,
        "max_early_data" => request.max_early_data = Some(number()),
        "num_tickets" => request.num_tickets = Some(number()),
        "no_anti_replay" => request.no_anti_replay = true,
        "anti_replay" => request.no_anti_replay = false,
        "stateless" => request.stateless = true,
        // `-certform` and `-CRLform` change nothing: both read PEM or DER.
        _ => {}
    }
    Ok(())
}

/// What the connections share once the command line is set up.
struct Setup {
    config: Option<Arc<ServerConfig>>,
    checker: Option<Arc<Checker>>,
    settings: Settings,
    /// The schemes the default certificate's key signs with.
    own_schemes: Vec<SignatureScheme>,
}

/// An anti-replay record that takes every ClientHello, for
/// `-no_anti_replay`.
struct NoAntiReplay;

impl AntiReplay for NoAntiReplay {
    fn first_use(
        &self,
        _client_random: &[u8; 32],
        _expires: oxi_ssl::tls::UnixTime,
        _now: oxi_ssl::tls::UnixTime,
    ) -> bool {
        true
    }
}

/// A certified key from a key file and a certificate file, named in the
/// messages with `prefix`: "server certificate" or "second server
/// certificate". The key goes straight into the certified key, which
/// wipes it, and never through a collection whose buffer would be freed
/// with a copy in it.
fn identity(
    key: &[u8],
    cert: &[u8],
    chain_file: Option<&[u8]>,
    prefix: &str,
    keyform: Option<FileFormat>,
    passphrase: Option<&[u8]>,
    io: &mut Io<'_>,
) -> Result<CertifiedKey, Stop> {
    let source = KeySource {
        path: Some(key),
        format: keyform,
        description: None,
        passphrase,
    };
    let private = source
        .private_key_as(&format!("{prefix} private key"), &KeyCodecs::default(), io)
        .map_err(|_| Stop(1))?;
    let bytes = read_file(&store_path(cert), cert, prefix, io)?;
    let Some(leaf) = certificates(&bytes).into_iter().next() else {
        say!(
            io.stderr,
            "Could not find or decode ",
            prefix,
            " from ",
            cert
        );
        return Err(Stop(1));
    };
    let mut chain = vec![leaf];
    if let Some(name) = chain_file {
        chain.extend(load_certificates(
            name,
            &format!("certificates of {prefix} chain"),
            io,
        )?);
    }
    CertifiedKey::new(chain, private).map_err(|_| {
        say!(io.stderr, "error setting private key");
        Stop(1)
    })
}

fn prepare(request: &Request<'_>, io: &mut Io<'_>) -> Result<Setup, Stop> {
    if let Some(line) = request.tls.conflict() {
        say!(io.stderr, line);
        return Err(Stop(1));
    }
    let psk = request.tls.psk_key(b"Client_identity").map_err(|line| {
        if let Some(line) = line {
            say!(io.stderr, line);
        }
        Stop(1)
    })?;
    if request.early_data && request.rev {
        say!(io.stderr, "Can't use -early_data in combination with -rev");
        return Err(Stop(1));
    }
    let passphrase = match request.pass {
        Some(source) => {
            pass::fetch("s_server", Some(source), None, pass::PASSWORD_FAILURE, io)
                .map_err(|_| Stop(1))?
                .input
        }
        None => None,
    };
    let passphrase_bytes = passphrase.as_deref().map(Vec::as_slice);
    let mut certified = Vec::with_capacity(1);
    if !request.nocert {
        let cert = request.cert.unwrap_or(b"server.pem");
        let key = request.key.unwrap_or(cert);
        certified.push(identity(
            key,
            cert,
            request.cert_chain,
            "server certificate",
            request.keyform,
            passphrase_bytes,
            io,
        )?);
    }
    let mut second = None;
    if request.servername.is_some() {
        let cert = request.cert2.unwrap_or(b"server2.pem");
        let key = request.key2.unwrap_or(cert);
        second = Some(identity(
            key,
            cert,
            None,
            "second server certificate",
            request.keyform,
            passphrase_bytes,
            io,
        )?);
    }
    drop(passphrase);
    let mut crls = Vec::new();
    for name in &request.crls {
        crls.push(load_crls(name, "CRL", io)?);
    }
    let settings = request.tls.settings().map_err(|line| {
        say!(io.stderr, line);
        Stop(1)
    })?;
    let alpn = match request.tls.alpn {
        Some(value) => Some(names::alpn(value).ok_or(Stop(1))?),
        None => None,
    };
    let trust = Trust {
        ca_file: request.trust.ca_file,
        ca_path: request.trust.ca_path,
        ca_store: request.trust.ca_store,
        no_ca_file: request.trust.no_ca_file,
        no_ca_path: request.trust.no_ca_path,
        trusted: None,
        crls,
    };
    let store = trust.load().map_err(|_| Stop(1))?;
    if request.output() == Output::Full {
        say!(io.stdout, "Using default temp DH parameters");
    }
    let keylog = match request.tls.keylog {
        Some(name) => Some(Arc::new(
            KeyLogFile::open(&crate::opts::path(name)).map_err(|_| {
                say!(io.stderr, "Error writing keylog file ", name);
                Stop(1)
            })?,
        )),
        None => None,
    };
    let detail = match request.output() {
        Output::Full if !request.verify_quiet => Detail::Full,
        _ => Detail::Errors,
    };
    let mut validation = request.validation.clone();
    if let Some((depth, _)) = request.verify {
        validation.options.max_depth = usize::try_from(depth).unwrap_or(0);
    }
    let checker = request.verify.map(|_| {
        Arc::new(Checker::new(
            store,
            validation,
            Purpose::SslClient,
            request.return_error,
            detail,
            request.names.flags(),
        ))
    });
    let own_schemes = certified
        .first()
        .map(|key| key.schemes().to_vec())
        .unwrap_or_default();
    let mut builder = ServerConfig::builder(certified);
    if let (Some(name), Some(second)) = (request.servername, second) {
        builder = builder.certificates_for_name(&String::from_utf8_lossy(name), vec![second]);
    }
    builder = options::server(&settings, &request.tls, builder);
    if let Some(alpn) = &alpn {
        let protocols: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
        builder = builder.alpn_protocols(&protocols);
    }
    if let Some(keylog) = keylog {
        builder = builder.key_log(keylog);
    }
    if let Some(psk) = psk {
        builder = builder.psk(psk);
    }
    if let Some(hint) = request.psk_hint {
        builder = builder.psk_identity_hint(hint);
    }
    if let Some(checker) = &checker {
        let verifier: Arc<dyn oxi_ssl::tls::CertificateVerifier> = checker.clone();
        let auth = if request.verify.is_some_and(|(_, required)| required) {
            ClientAuth::Required(verifier.clone())
        } else {
            ClientAuth::Optional(verifier.clone())
        };
        builder = builder
            .client_auth(auth)
            .post_handshake_auth(ClientAuth::Optional(verifier));
    }
    if let Some(tickets) = request.num_tickets {
        builder = builder.num_tickets(usize::try_from(tickets).unwrap_or(0));
    }
    if request.early_data {
        let most = request.max_early_data.unwrap_or(16384);
        builder = builder.max_early_data(u32::try_from(most).unwrap_or(u32::MAX));
        if request.no_anti_replay {
            builder = builder.anti_replay(Arc::new(NoAntiReplay));
        }
    }
    if request.stateless {
        builder = builder.hello_retry_cookie(true);
    }
    // With no certificate, the library serves the TLS 1.2 PSK suites
    // alone; a server that has no pre-shared key either, or only TLS 1.3,
    // listens and fails each handshake, as the oracle's without a suite it
    // can use.
    let config = match builder.build() {
        _ if settings.versions.is_empty() => None,
        Ok(config) => Some(Arc::new(config)),
        Err(_) if request.nocert => None,
        Err(_) => {
            say!(io.stderr, "Error setting up the TLS server");
            return Err(Stop(1));
        }
    };
    Ok(Setup {
        config,
        checker,
        settings,
        own_schemes,
    })
}

/// The counters the oracle prints when it ends and on its `-www` page.
#[derive(Default)]
struct Counters {
    accepts: usize,
    finished: usize,
    hits: usize,
    misses: usize,
}

impl Counters {
    fn lines(&self) -> Vec<String> {
        vec![
            "   0 items in the session cache".to_string(),
            "   0 client connects (SSL_connect())".to_string(),
            "   0 client renegotiates (SSL_connect())".to_string(),
            "   0 client connects that finished".to_string(),
            format!("{:4} server accepts (SSL_accept())", self.accepts),
            "   0 server renegotiates (SSL_accept())".to_string(),
            format!("{:4} server accepts that finished", self.finished),
            format!("{:4} session cache hits", self.hits),
            format!("{:4} session cache misses", self.misses),
            "   0 session cache timeouts".to_string(),
            "   0 callback cache hits".to_string(),
            "   0 cache full overflows (128 allowed)".to_string(),
        ]
    }
}

fn serve(request: &Request<'_>, setup: &Setup, io: &mut Io<'_>) -> u8 {
    let output = request.output();
    let listener = match address::listen(&request.target) {
        Ok(listener) => listener,
        Err(_) => {
            if output == Output::Full {
                for line in Counters::default().lines() {
                    say!(io.stdout, line);
                }
            }
            return 0;
        }
    };
    if output == Output::Full {
        if request.target.port.parse::<u16>().ok() == Some(0) {
            match listener.local_addr() {
                Ok(address) => say!(io.stdout, format!("ACCEPT {address}")),
                Err(_) => say!(io.stdout, "ACCEPT"),
            }
        } else {
            say!(io.stdout, "ACCEPT");
        }
    }
    let _ = io.stdout.flush();
    let (events, received) = mpsc::channel();
    input::pump_stdin(io, &events);
    let mut pending = VecDeque::new();
    let mut counters = Counters::default();
    let mut served = 0i64;
    let mut id = 0u64;
    let code = loop {
        if request.naccept.is_some_and(|most| served >= most) {
            break 0;
        }
        let Ok((socket, _)) = listener.accept() else {
            break 1;
        };
        served += 1;
        id += 1;
        let Ok(reader) = socket.try_clone() else {
            break 1;
        };
        let ended = std::thread::scope(|scope| {
            input::pump_socket(scope, id, reader, events.clone());
            let mut link = Link::new(id, socket, &received, std::mem::take(&mut pending));
            link.capture_hello();
            let ended = connection(request, setup, &mut link, &mut counters, io);
            pending = link.into_pending();
            ended
        });
        if ended == Ended::Exit {
            break 0;
        }
    };
    if output == Output::Full {
        for line in counters.lines() {
            say!(io.stdout, line);
        }
    }
    let _ = io.stdout.flush();
    code
}

/// How a connection ended.
#[derive(PartialEq, Eq)]
enum Ended {
    /// Take the next connection.
    Next,
    /// `Q`: end the server.
    Exit,
}

fn connection(
    request: &Request<'_>,
    setup: &Setup,
    link: &mut Link<'_>,
    counters: &mut Counters,
    io: &mut Io<'_>,
) -> Ended {
    let output = request.output();
    counters.accepts += 1;
    let Some(config) = &setup.config else {
        closed_with_error(output, io);
        return Ended::Next;
    };
    let mut connection = Connection::server(config.clone(), Box::new(SystemRng));
    let result = link.handshake(&mut connection);
    let verdict = setup.checker.as_ref().map(|checker| checker.take());
    for line in verdict.iter().flat_map(|verdict| &verdict.lines) {
        say!(io.stderr, line);
    }
    if result.is_err() {
        closed_with_error(output, io);
        return Ended::Next;
    }
    counters.finished += 1;
    if connection.protocol_version() == Some(ProtocolVersion::Tls12) {
        if connection.is_resumed() {
            counters.hits += 1;
        } else {
            counters.misses += 1;
        }
    }
    let offer = link.offer().unwrap_or_default();
    // The echo and the page say when a connection starts and ends.
    let framed = request.rev || request.www;
    if framed && output == Output::Brief {
        say!(io.stderr, "CONNECTION ESTABLISHED");
    }
    match output {
        Output::Brief => brief_lines(request, setup, &connection, &offer, verdict.as_ref(), io),
        // `-www` prints the session where the connection lines go.
        Output::Full if request.www => {
            for line in session_block(request, &connection, verdict.as_ref()) {
                say!(io.stdout, line);
            }
        }
        Output::Full => full_lines(&connection, &offer, &setup.settings, io),
        Output::Quiet => {}
    }
    let early = early_data(&mut connection);
    if request.www {
        // The 0-RTT data starts the request, which the page answers.
        let page = status_page(request, &connection, &offer, verdict.as_ref(), counters);
        return www(request, &mut connection, link, &page, early, io);
    }
    let _ = io.stdout.write_all(&early);
    exchange(request, &mut connection, link, io)
}

/// A handshake that failed: `ERROR` on stderr, then the closing lines.
fn closed_with_error(output: Output, io: &mut Io<'_>) {
    say!(io.stderr, "ERROR");
    if output == Output::Full {
        say!(io.stdout, "shutting down SSL");
        say!(io.stdout, "CONNECTION CLOSED");
    }
}

/// The 0-RTT data the client sent, which the oracle prints on stdout.
fn early_data(connection: &mut Connection) -> Vec<u8> {
    let mut early = Vec::new();
    let mut buffer = vec![0u8; input::CHUNK];
    loop {
        let read = connection.read_early_data(&mut buffer);
        if read == 0 {
            break;
        }
        early.extend_from_slice(buffer.get(..read).unwrap_or_default());
    }
    early
}

/// `-brief`'s lines about the connection, on stderr.
fn brief_lines(
    request: &Request<'_>,
    setup: &Setup,
    connection: &Connection,
    offer: &Offer,
    verdict: Option<&Verdict>,
    io: &mut Io<'_>,
) {
    let version = connection
        .protocol_version()
        .unwrap_or(ProtocolVersion::Tls13);
    say!(
        io.stderr,
        "Protocol version: ",
        names::version_name(version)
    );
    if !offer.suites.is_empty() {
        say!(
            io.stderr,
            "Client cipher list: ",
            hello::names(&offer.suites, hello::offered_suite_name)
        );
    }
    let suite = connection
        .cipher_suite()
        .map(|suite| suite.name())
        .or_else(|| {
            connection
                .tls12_cipher_suite()
                .map(|suite| suite.openssl_name())
        })
        .unwrap_or("(NONE)");
    say!(io.stderr, "Ciphersuite: ", suite);
    let resumed = connection.is_resumed();
    if let Some(sigalgs) = offer.sigalgs.as_ref().filter(|_| !resumed) {
        say!(
            io.stderr,
            "Signature Algorithms: ",
            hello::names(sigalgs, hello::sigalg_name)
        );
    }
    if let Some(scheme) = connection
        .signature_scheme()
        .or_else(|| rsa_key_exchange_scheme(setup, connection, offer))
    {
        say!(io.stderr, "Own signature type: ", scheme.name());
    }
    match connection.peer_certificates().first() {
        Some(leaf) => {
            say!(
                io.stderr,
                "Peer certificate: ",
                summary::name(leaf.subject(), request.names.flags())
            );
            if let Some(scheme) = connection.peer_signature_scheme() {
                say!(io.stderr, "Hash used: ", names::digest_name(scheme));
                say!(io.stderr, "Signature type: ", scheme.name());
            }
            match verdict.and_then(|verdict| verdict.failure) {
                Some(failure) => say!(io.stderr, "Verification error: ", failure.text),
                None => say!(io.stderr, "Verification: OK"),
            }
        }
        None => say!(io.stderr, "No peer certificate or raw public key"),
    }
    if version == ProtocolVersion::Tls12
        && !resumed
        && let Some(formats) = &offer.point_formats
    {
        let list: Vec<&str> = formats
            .iter()
            .map(|&f| hello::point_format_name(f))
            .collect();
        say!(
            io.stderr,
            "Supported Elliptic Curve Point Formats: ",
            list.join(":")
        );
    }
    let tls12_resumed = resumed && version == ProtocolVersion::Tls12;
    if let Some(groups) = offer.groups.as_ref().filter(|_| !tls12_resumed) {
        say!(
            io.stderr,
            "Supported groups: ",
            hello::names(groups, hello::group_name)
        );
    }
    if version == ProtocolVersion::Tls13 {
        match connection.group() {
            Some(group) => say!(io.stderr, "Peer Temp Key: ", temp_key(group)),
            // A key exchange by the pre-shared key alone has no group.
            None => say!(io.stderr, "Negotiated TLS1.3 group NID: 0"),
        }
    }
}

/// The scheme the oracle reports as its own in a full TLS 1.2 handshake
/// with RSA key exchange, which signs nothing: the first scheme the
/// client offered that the certificate's key signs with.
fn rsa_key_exchange_scheme(
    setup: &Setup,
    connection: &Connection,
    offer: &Offer,
) -> Option<SignatureScheme> {
    let suite = connection.tls12_cipher_suite()?;
    if connection.is_resumed() || !suite.key_exchange().uses_rsa_encryption() {
        return None;
    }
    offer
        .sigalgs
        .iter()
        .flatten()
        .filter_map(|&code| SignatureScheme::from_code(code))
        .find(|scheme| setup.own_schemes.contains(scheme))
}

/// A key exchange group as the server's `Peer Temp Key:` names it: an
/// ECDHE key with its size, a pure ML-KEM key by its key type
/// (`ML-KEM-768`), and a hybrid by its group's name.
fn temp_key(group: NamedGroup) -> String {
    if let GroupKind::MlKem(_) = group.kind() {
        return group.name().replacen("MLKEM", "ML-KEM-", 1);
    }
    let line = names::key_exchange_line(group);
    match line.strip_prefix("Peer Temp Key: ") {
        Some(rest) => rest.to_string(),
        None => group.name().to_string(),
    }
}

/// The full output's lines about the connection, on stdout.
fn full_lines(connection: &Connection, offer: &Offer, settings: &Settings, io: &mut Io<'_>) {
    let shared: Vec<u16> = offer.suites.clone();
    if !shared.is_empty() {
        say!(
            io.stdout,
            "Shared ciphers:",
            hello::names(&shared, hello::suite_name)
        );
    }
    if let Some(sigalgs) = &offer.sigalgs {
        say!(
            io.stdout,
            "Signature Algorithms: ",
            hello::names(sigalgs, hello::sigalg_name)
        );
        let ours: Vec<u16> = sigalgs
            .iter()
            .copied()
            .filter(|&code| {
                SignatureScheme::from_code(code).is_some_and(|scheme| match &settings.sigalgs {
                    Some(list) => list.contains(&scheme),
                    None => scheme.is_supported() || scheme.is_supported_tls12(),
                })
            })
            .collect();
        say!(
            io.stdout,
            "Shared Signature Algorithms: ",
            hello::names(&ours, hello::sigalg_name)
        );
    }
    if let Some(groups) = &offer.groups {
        say!(
            io.stdout,
            "Supported groups: ",
            hello::names(groups, hello::group_name)
        );
        let ours: Vec<u16> = groups
            .iter()
            .copied()
            .filter(|&code| {
                NamedGroup::from_code(code).is_some_and(|group| match &settings.groups {
                    Some(list) => list.groups.contains(&group) || list.dhe.contains(&group),
                    // The TLS 1.3 groups, and the DHE suites' ffdhe2048
                    // and ffdhe3072.
                    None => {
                        group.is_supported()
                            || matches!(group, NamedGroup::Ffdhe2048 | NamedGroup::Ffdhe3072)
                    }
                })
            })
            .collect();
        say!(
            io.stdout,
            "Shared groups: ",
            hello::names(&ours, hello::group_name)
        );
    }
    let suite = connection
        .cipher_suite()
        .map(|suite| suite.name())
        .or_else(|| {
            connection
                .tls12_cipher_suite()
                .map(|suite| suite.openssl_name())
        })
        .unwrap_or("(NONE)");
    say!(io.stdout, "CIPHER is ", suite);
    if connection.protocol_version() == Some(ProtocolVersion::Tls12) {
        say!(io.stdout, "Secure Renegotiation IS supported");
    } else {
        say!(io.stdout, "This TLS version forbids renegotiation.");
    }
}

/// Data both ways: the client's to stdout, or reversed lines back with
/// `-rev`, and stdin to the client, with the command letters.
fn exchange(
    request: &Request<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    io: &mut Io<'_>,
) -> Ended {
    let output = request.output();
    let mut line = Vec::new();
    let mut stdin_open = !request.rev;
    loop {
        let mut buffer = vec![0u8; input::CHUNK];
        loop {
            let read = connection.read(&mut buffer);
            if read == 0 {
                break;
            }
            let data = buffer.get(..read).unwrap_or_default();
            if request.rev {
                for &byte in data {
                    line.push(byte);
                    if byte == b'\n' {
                        let text = std::mem::take(&mut line);
                        let body = text.strip_suffix(b"\n").unwrap_or(&text);
                        let body = body.strip_suffix(b"\r").unwrap_or(body);
                        if body == b"CLOSE" {
                            let _ = connection.close();
                            let _ = link.flush(connection);
                            return finish(output, request.rev, io, Ended::Next);
                        }
                        let mut reply: Vec<u8> = body.iter().rev().copied().collect();
                        reply.push(b'\n');
                        let _ = connection.send(&reply);
                        let _ = link.flush(connection);
                    }
                }
            } else {
                let _ = io.stdout.write_all(data);
            }
        }
        let _ = io.stdout.flush();
        if connection.peer_closed() {
            let _ = connection.close();
            let _ = link.flush(connection);
            return finish(output, request.rev, io, Ended::Next);
        }
        match link.next(stdin_open) {
            Event::Net(_, bytes) => {
                let result = connection.receive(&bytes, link::now());
                if link.flush(connection).is_err() || result.is_err() {
                    return finish(output, request.rev, io, Ended::Next);
                }
            }
            Event::NetEnd(_) => return finish(output, request.rev, io, Ended::Next),
            Event::Input(bytes) => match command(&bytes, connection, link, io) {
                Command::End(ended) => return finish(output, request.rev, io, ended),
                Command::Done => {}
                Command::Data => {
                    let data = if request.crlf { crlf(&bytes) } else { bytes };
                    if connection.send(&data).is_err() || link.flush(connection).is_err() {
                        return finish(output, request.rev, io, Ended::Next);
                    }
                }
            },
            // Stdin has ended: the oracle stops reading it and goes on
            // serving.
            Event::InputEnd => stdin_open = false,
        }
    }
}

fn crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        if byte == b'\n' {
            out.push(b'\r');
        }
        out.push(byte);
    }
    out
}

/// What a chunk of stdin was.
enum Command {
    /// Data for the client.
    Data,
    /// A command letter, acted on.
    Done,
    /// A command letter that ends the connection.
    End(Ended),
}

/// A command letter alone on a line at the start of a chunk of stdin,
/// acted on, as the oracle's are.
fn command(
    bytes: &[u8],
    connection: &mut Connection,
    link: &mut Link<'_>,
    io: &mut Io<'_>,
) -> Command {
    let ends_line = bytes
        .get(1)
        .is_none_or(|&byte| byte == b'\n' || byte == b'\r');
    let Some(&letter) = bytes.first().filter(|_| ends_line) else {
        return Command::Data;
    };
    match letter {
        b'q' | b'Q' => {
            let _ = connection.close();
            let _ = link.flush(connection);
            Command::End(if letter == b'Q' {
                Ended::Exit
            } else {
                Ended::Next
            })
        }
        b'k' | b'K' => {
            if connection.update_keys(letter == b'K').is_ok() {
                let _ = link.flush(connection);
                say!(io.stdout, "KEY UPDATE");
            }
            Command::Done
        }
        b'c' => {
            if connection.request_client_certificate().is_ok() {
                let _ = link.flush(connection);
                say!(io.stdout, "SSL_verify_client_post_handshake succeeded");
            } else {
                say!(io.stdout, "SSL_verify_client_post_handshake failed");
            }
            Command::Done
        }
        b'P' => {
            link.write_raw(b"Lets print some clear text\n");
            Command::Done
        }
        _ => Command::Data,
    }
}

/// The lines a connection's end prints; `-brief` reports the end of a
/// `-rev` or `-www` connection (`framed`) on stderr.
fn finish(output: Output, framed: bool, io: &mut Io<'_>, ended: Ended) -> Ended {
    if framed && output == Output::Brief {
        say!(io.stderr, "CONNECTION CLOSED");
    }
    finish_quietly(output, io, ended)
}

/// The full output's closing lines.
fn finish_quietly(output: Output, io: &mut Io<'_>, ended: Ended) -> Ended {
    if output == Output::Full {
        say!(io.stdout, "DONE");
        say!(io.stdout, "shutting down SSL");
        say!(io.stdout, "CONNECTION CLOSED");
    }
    ended
}

/// `-www`: reads the request, after what `received` holds, and answers
/// `GET /` with the status `page`.
fn www(
    request: &Request<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    page: &[u8],
    mut received: Vec<u8>,
    io: &mut Io<'_>,
) -> Ended {
    let output = request.output();
    let mut buffer = vec![0u8; input::CHUNK];
    while !received.windows(2).any(|w| w == b"\n\n")
        && !received.windows(4).any(|w| w == b"\r\n\r\n")
    {
        let read = connection.read(&mut buffer);
        if read > 0 {
            received.extend_from_slice(buffer.get(..read).unwrap_or_default());
            continue;
        }
        if connection.peer_closed() {
            break;
        }
        match link.next(false) {
            Event::Net(_, bytes) => {
                let result = connection.receive(&bytes, link::now());
                if link.flush(connection).is_err() || result.is_err() {
                    return www_end(output, io);
                }
            }
            _ => return www_end(output, io),
        }
    }
    if received.starts_with(b"GET ") {
        let _ = connection.send(page);
    }
    let _ = connection.close();
    let _ = link.flush(connection);
    www_end(output, io)
}

/// The end of a `-www` connection, which only `-brief` reports.
fn www_end(output: Output, io: &mut Io<'_>) -> Ended {
    if output == Output::Brief {
        say!(io.stderr, "CONNECTION CLOSED");
    }
    Ended::Next
}

/// The session as `SSL_SESSION_print` shows it, without what the library
/// keeps to itself: the session ID, the resumption PSK or master key, and
/// the ticket.
fn session_block(
    request: &Request<'_>,
    connection: &Connection,
    verdict: Option<&Verdict>,
) -> Vec<String> {
    let version = connection
        .protocol_version()
        .unwrap_or(ProtocolVersion::Tls13);
    let suite = connection
        .cipher_suite()
        .map(|suite| suite.name())
        .or_else(|| {
            connection
                .tls12_cipher_suite()
                .map(|suite| suite.openssl_name())
        })
        .unwrap_or("(NONE)");
    let (code, text) = verdict
        .and_then(|verdict| verdict.failure)
        .map_or((0, "ok"), |failure| (failure.code, failure.text));
    let mut lines = vec![
        "SSL-Session:".to_string(),
        format!("    Protocol  : {}", names::version_name(version)),
        format!("    Cipher    : {suite}"),
        "    Session-ID: ".to_string(),
        "    Session-ID-ctx: 01000000".to_string(),
        format!(
            "    PSK identity: {}",
            connection.psk_identity().map_or_else(
                || "None".to_string(),
                |id| String::from_utf8_lossy(id).into_owned()
            )
        ),
        format!(
            "    PSK identity hint: {}",
            request.psk_hint.map_or_else(
                || "None".to_string(),
                |hint| String::from_utf8_lossy(hint).into_owned()
            )
        ),
        "    SRP username: None".to_string(),
        format!("    Start Time: {}", crate::verification::now()),
        "    Timeout   : 7200 (sec)".to_string(),
        format!("    Verify return code: {code} ({text})"),
    ];
    let ems = version == ProtocolVersion::Tls12 && connection.extended_master_secret();
    lines.push(format!(
        "    Extended master secret: {}",
        if ems { "yes" } else { "no" }
    ));
    if version == ProtocolVersion::Tls13 {
        let most = if request.early_data {
            request.max_early_data.unwrap_or(16384)
        } else {
            0
        };
        lines.push(format!("    Max Early Data: {most}"));
    }
    lines
}

/// The `-www` page: the command line, the connection, and the counters,
/// as far as the library shows them.
fn status_page(
    request: &Request<'_>,
    connection: &Connection,
    offer: &Offer,
    verdict: Option<&Verdict>,
    counters: &Counters,
) -> Vec<u8> {
    let mut page = String::from(
        "HTTP/1.0 200 ok\r\nContent-type: text/html\r\n\r\n<HTML><BODY BGCOLOR=\"#ffffff\">\n<pre>\n\n",
    );
    page.push_str("s_server");
    for arg in request.args {
        page.push(' ');
        page.push_str(&String::from_utf8_lossy(arg));
    }
    page.push_str(" \n");
    page.push_str("<h1>OpenSSL with ECH</h1>\n<h2>\nECH not configured\n</h2>\n<h2>TLS Session details</h2>\n<pre>\n<pre>\n\n");
    let tls12 = connection.protocol_version() == Some(ProtocolVersion::Tls12);
    page.push_str(if tls12 {
        "Secure Renegotiation IS supported\n"
    } else {
        "Secure Renegotiation IS NOT supported\n"
    });
    page.push_str("---\nCiphers common between both SSL end points:\n");
    page.push_str(&hello::names(&offer.suites, hello::suite_name).replace(':', " "));
    page.push('\n');
    if let Some(sigalgs) = &offer.sigalgs {
        page.push_str(&format!(
            "Signature Algorithms: {}\n",
            hello::names(sigalgs, hello::sigalg_name)
        ));
    }
    if let Some(groups) = &offer.groups {
        page.push_str(&format!(
            "Supported groups: {}\n",
            hello::names(groups, hello::group_name)
        ));
    }
    let suite = connection
        .cipher_suite()
        .map(|suite| suite.name())
        .or_else(|| {
            connection
                .tls12_cipher_suite()
                .map(|suite| suite.openssl_name())
        })
        .unwrap_or("(NONE)");
    let version = names::version_name(
        connection
            .protocol_version()
            .unwrap_or(ProtocolVersion::Tls13),
    );
    let new = if connection.is_resumed() {
        "Reused"
    } else {
        "New"
    };
    page.push_str(&format!("---\n{new}, {version}, Cipher is {suite}\n"));
    for line in session_block(request, connection, verdict) {
        page.push_str(&line);
        page.push('\n');
    }
    page.push_str("---\n");
    for line in counters.lines() {
        page.push_str(&line);
        page.push('\n');
    }
    page.push_str("---\n");
    match connection.peer_certificates().first() {
        Some(leaf) => {
            page.push_str("Client certificate\n");
            page.push_str(&leaf.to_pem());
        }
        None => page.push_str("no client certificate available\n"),
    }
    page.push_str("</pre></BODY></HTML>\r\n\r\n");
    page.into_bytes()
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn options_are_refused_as_the_oracle_refuses_them() {
        let (code, _, err) = run(&["s_server", "-naccept", "0"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "s_server: Non-positive number \"0\" for option -naccept\ns_server: Use -help for summary.\n"
            )
        );
        let (code, _, err) = run(&["s_server", "x"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "s_server: Extra option: \"x\"\ns_server: Use -help for summary.\n"
            )
        );
        let (code, _, err) = run(&["s_server", "-cert", "/nonexistent/x.pem"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "Could not open file or uri for loading server certificate private key from /nonexistent/x.pem: No such file or directory\n"
            )
        );
    }

    /// The TLS fixtures of `scripts/tls-fixtures.sh`.
    fn fixture(relative: &str) -> String {
        format!(
            "{}/../oxi-ssl-conformance/vectors/oracle/4.1.1/tls/{relative}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    fn identity(name: &str) -> Vec<String> {
        vec![
            "-cert".into(),
            fixture(&format!("self/{name}.pem")),
            "-key".into(),
            fixture(&format!("self/{name}.key")),
        ]
    }

    /// What one `s_client` and `s_server` session in process printed.
    struct Session {
        client_code: u8,
        client_out: String,
        client_err: String,
        server_out: String,
        server_err: String,
    }

    /// Runs `args` in process, as `run` does, with owned arguments.
    fn dispatch(args: &[String], stdin: &[u8]) -> (u8, String, String) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&args, stdin)
    }

    /// Runs `s_server` with `server` for one connection and `s_client`
    /// with `client` against it, in this process, the client fed `stdin`.
    /// A client that finds the port not yet open is run again, for up to
    /// 30 seconds: the server's readiness is a connection that succeeds.
    /// The refusal is matched by any errno, since ECONNREFUSED is 111 on
    /// Linux, 61 on macOS, and 10061 on Windows.
    fn session(server: &[String], client: &[String], stdin: &[u8]) -> Session {
        session_at(server, "127.0.0.1", client, stdin)
    }

    /// As [`session`], with the client connecting to `host`, which names
    /// the server's loopback address.
    fn session_to(server: &[String], host: &str, client: &[String]) -> Session {
        session_at(server, host, client, b"")
    }

    fn session_at(server: &[String], host: &str, client: &[String], stdin: &[u8]) -> Session {
        let (mut clients, server_out, server_err) =
            sessions_at(server, host, &[(client.to_vec(), stdin.to_vec())]);
        let (client_code, client_out, client_err) = clients.pop().unwrap_or_default();
        Session {
            client_code,
            client_out,
            client_err,
            server_out,
            server_err,
        }
    }

    /// One server for each of `clients` in turn, each with its stdin; what
    /// each client printed, then the server's stdout and stderr.
    fn sessions_at(
        server: &[String],
        host: &str,
        clients: &[(Vec<String>, Vec<u8>)],
    ) -> (Vec<(u8, String, String)>, String, String) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .map(|address| address.port())
            .unwrap_or(0);
        let mut server_args = vec![
            "s_server".to_string(),
            "-accept".into(),
            format!("127.0.0.1:{port}"),
            "-naccept".into(),
            clients.len().to_string(),
        ];
        server_args.extend_from_slice(server);
        let server_thread = std::thread::spawn(move || dispatch(&server_args, b""));
        let mut ran_clients = Vec::new();
        for (client, stdin) in clients {
            let mut client_args = vec![
                "s_client".to_string(),
                "-connect".into(),
                format!("{host}:{port}"),
            ];
            client_args.extend_from_slice(client);
            let start = std::time::Instant::now();
            ran_clients.push(loop {
                let ran = dispatch(&client_args, stdin);
                if ran.2.contains("connect:errno=") && start.elapsed().as_secs() < 30 {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                break ran;
            });
        }
        // A client that never connected, such as one whose session file is
        // missing, leaves the server waiting: bare connections, which fail
        // their handshakes, end its count, for up to 30 seconds.
        let start = std::time::Instant::now();
        while !server_thread.is_finished() && start.elapsed().as_secs() < 30 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            if !server_thread.is_finished() {
                drop(std::net::TcpStream::connect(("127.0.0.1", port)));
            }
        }
        assert!(
            server_thread.is_finished(),
            "the server did not end within 30 seconds of its clients"
        );
        let (_, server_out, server_err) = server_thread.join().unwrap_or_default();
        (ran_clients, server_out, server_err)
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_string()).collect()
    }

    /// A server with the self-signed `key` certificate and `extra`.
    fn server(key: &str, extra: &[&str]) -> Vec<String> {
        let mut args = identity(key);
        args.extend(strings(extra));
        args
    }

    /// A `-brief` client trusting the self-signed `key` certificate.
    fn client(key: &str, extra: &[&str]) -> Vec<String> {
        let mut args = strings(&["-brief", "-verify_return_error", "-CAfile"]);
        args.push(fixture(&format!("self/{key}.pem")));
        args.extend(strings(extra));
        args
    }

    fn line<'a>(text: &'a str, key: &str) -> Option<&'a str> {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(": "))
    }

    const EC: &str = "ecdsa_secp256r1_sha256";

    #[test]
    fn a_brief_session_in_process() {
        let ran = session(&server(EC, &["-brief"]), &client(EC, &[]), b"ping\n");
        assert_eq!(ran.client_code, 0, "{}", ran.client_err);
        assert_eq!(line(&ran.client_err, "Verification"), Some("OK"));
        assert_eq!(line(&ran.client_err, "Protocol version"), Some("TLSv1.3"));
        assert_eq!(
            line(&ran.server_err, "Own signature type"),
            Some("ecdsa_secp256r1_sha256")
        );
        assert_eq!(ran.server_out, "ping\n");
        assert!(ran.client_err.ends_with("DONE\n"), "{}", ran.client_err);
    }

    #[test]
    fn versions_suites_groups_and_sigalgs_reach_the_handshake() {
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-SHA"]),
            b"",
        );
        assert_eq!(line(&ran.client_err, "Protocol version"), Some("TLSv1.2"));
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("ECDHE-ECDSA-AES128-SHA")
        );
        let ran = session(
            &server(
                EC,
                &["-brief", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"],
            ),
            &client(EC, &["-groups", "SecP384r1MLKEM1024:x448"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("TLS_CHACHA20_POLY1305_SHA256")
        );
        assert_eq!(
            line(&ran.client_err, "Negotiated TLS1.3 group"),
            Some("SecP384r1MLKEM1024")
        );
        let ran = session(
            &server(EC, &["-brief", "-groups", "x448"]),
            &client(EC, &["-curves", "x25519:x448", "-no_tls1_2"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Peer Temp Key"),
            Some("X448, 448 bits")
        );
        let ran = session(
            &server("rsa_pss_rsae", &["-brief"]),
            &client("rsa_pss_rsae", &["-sigalgs", "rsa_pss_rsae_sha384"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Signature type"),
            Some("rsa_pss_rsae_sha384")
        );
        let ran = session(
            &server(
                "rsa_pss_rsae",
                &["-brief", "-sigalgs", "rsa_pss_rsae_sha512"],
            ),
            &client("rsa_pss_rsae", &[]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Signature type"),
            Some("rsa_pss_rsae_sha512")
        );
        let ran = session(
            &server(
                EC,
                &["-brief", "-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-SHA"],
            ),
            &client(EC, &[]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("ECDHE-ECDSA-AES256-SHA")
        );
        let ran = session(
            &server(
                EC,
                &[
                    "-brief",
                    "-tls1_3",
                    "-ciphersuites",
                    "TLS_AES_128_GCM_SHA256",
                ],
            ),
            &client(EC, &[]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("TLS_AES_128_GCM_SHA256")
        );
    }

    #[test]
    fn alpn_sni_and_pre_shared_keys_reach_the_handshake() {
        let ran = session(
            &server(EC, &["-alpn", "h2,http/1.1"]),
            &strings(&["-alpn", "http/1.1"]),
            b"",
        );
        assert!(
            ran.client_out.contains("\nALPN protocol: http/1.1\n"),
            "{}",
            ran.client_out
        );
        let mut sni = server(EC, &["-brief", "-servername", "localhost", "-cert2"]);
        sni.extend([
            fixture("self/ed25519.pem"),
            "-key2".into(),
            fixture("self/ed25519.key"),
        ]);
        let ran = session(&sni, &strings(&["-brief", "-servername", "localhost"]), b"");
        assert_eq!(line(&ran.client_err, "Signature type"), Some("ed25519"));
        let ran = session(&sni, &strings(&["-brief"]), b"");
        assert_eq!(
            line(&ran.client_err, "Signature type"),
            Some("ecdsa_secp256r1_sha256")
        );
        assert!(ran.client_err.starts_with("Can't use SSL_get_servername\n"));
        // The TLS library's server needs a certificate, so the pre-shared
        // key serves beside one.
        let psk = "0123456789abcdef0123456789abcdef";
        let psk_server = server(
            EC,
            &["-brief", "-tls1_2", "-psk", psk, "-psk_identity", "who"],
        );
        let ran = session(
            &psk_server,
            &strings(&[
                "-brief",
                "-tls1_2",
                "-psk",
                psk,
                "-psk_identity",
                "who",
                "-cipher",
                "PSK",
            ]),
            b"",
        );
        assert_eq!(ran.client_code, 0, "{}", ran.client_err);
        // OpenSSL's PSK list puts DHE_PSK before ECDHE_PSK, and the server
        // takes ChaCha20-Poly1305 first.
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("DHE-PSK-CHACHA20-POLY1305")
        );
        let ran = session(
            &psk_server,
            &strings(&["-brief", "-tls1_2", "-psk", psk, "-cipher", "PSK"]),
            b"",
        );
        assert_eq!(ran.client_code, 1, "{}", ran.client_err);
    }

    #[test]
    fn client_certificates_and_verification_options_reach_the_check() {
        let ran = session(
            &server(
                EC,
                &[
                    "-brief",
                    "-Verify",
                    "1",
                    "-CAfile",
                    &fixture("self/ed25519.pem"),
                ],
            ),
            &client(
                EC,
                &[
                    "-cert",
                    &fixture("self/ed25519.pem"),
                    "-key",
                    &fixture("self/ed25519.key"),
                ],
            ),
            b"",
        );
        assert_eq!(
            line(&ran.server_err, "Peer certificate"),
            Some("CN=localhost")
        );
        assert_eq!(line(&ran.server_err, "Verification"), Some("OK"));
        assert_eq!(line(&ran.client_err, "Own signature type"), Some("ed25519"));
        let ran = session(
            &server(EC, &["-brief", "-Verify", "1"]),
            &client(EC, &[]),
            b"",
        );
        assert!(ran.server_err.contains("ERROR\n"), "{}", ran.server_err);
        let ran = session(
            &server(EC, &["-brief"]),
            &strings(&["-brief", "-verify_return_error"]),
            b"",
        );
        assert_eq!(ran.client_code, 1);
        assert!(
            ran.client_err
                .contains("verify error:num=18:self-signed certificate\n"),
            "{}",
            ran.client_err
        );
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-verify_hostname", "localhost"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Verified peername"),
            Some("localhost")
        );
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-verify_hostname", "other.example"]),
            b"",
        );
        assert_eq!(ran.client_code, 1);
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-purpose", "smimesign"]),
            b"",
        );
        assert_eq!(ran.client_code, 1);
    }

    /// The bytes `s_client`'s full summary says the handshake wrote.
    fn written(args: &[&str]) -> usize {
        let ran = session(&server(EC, &[]), &strings(args), b"");
        ran.client_out
            .lines()
            .find_map(|line| {
                let rest = line.strip_prefix("SSL handshake has read ")?;
                rest.split(" and written ")
                    .nth(1)?
                    .split(' ')
                    .next()?
                    .parse()
                    .ok()
            })
            .unwrap_or(0)
    }

    #[test]
    fn extension_switches_change_the_client_hello() {
        let tls13 = written(&[]);
        assert!(tls13 > 0);
        assert!(written(&["-no_middlebox"]) < tls13);
        let tls12 = written(&["-tls1_2"]);
        assert!(written(&["-tls1_2", "-no_etm"]) < tls12);
        assert!(written(&["-tls1_2", "-no_ems"]) < tls12);
        assert!(written(&["-tls1_2", "-no_ticket"]) < tls12);
        assert!(
            written(&["-groups", "*x25519:*secp256r1"])
                < written(&["-groups", "*x25519:*SecP384r1MLKEM1024"])
        );
    }

    #[test]
    fn server_switches_reach_the_handshake() {
        let ran = session(&server(EC, &["-no_ems"]), &strings(&["-tls1_2"]), b"");
        assert!(
            ran.client_out
                .contains("\n    Extended master secret: no\n"),
            "{}",
            ran.client_out
        );
        let read = |server_args: &[&str]| {
            let ran = session(&server(EC, server_args), &[], b"");
            ran.client_out
                .lines()
                .find_map(|line| {
                    line.strip_prefix("SSL handshake has read ")?
                        .split(' ')
                        .next()?
                        .parse::<usize>()
                        .ok()
                })
                .unwrap_or(0)
        };
        assert!(read(&["-stateless"]) > read(&[]));
        let cbc = |server_args: &[&str]| {
            let ran = session(
                &server(EC, server_args),
                &strings(&["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-SHA"]),
                b"",
            );
            ran.client_out
                .lines()
                .find_map(|line| {
                    line.strip_prefix("SSL handshake has read ")?
                        .split(' ')
                        .next()?
                        .parse::<usize>()
                        .ok()
                })
                .unwrap_or(0)
        };
        assert!(cbc(&["-no_etm"]) < cbc(&[]));
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-ciphersuites", "TLS_AES_128_GCM_SHA256"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("TLS_AES_128_GCM_SHA256")
        );
    }

    #[test]
    fn names_reach_the_handshake() {
        let mut sni = server(EC, &["-brief", "-servername", "localhost", "-cert2"]);
        sni.extend([
            fixture("self/ed25519.pem"),
            "-key2".into(),
            fixture("self/ed25519.key"),
        ]);
        let by_name = session_to(&sni, "localhost", &strings(&["-brief"]));
        assert_eq!(line(&by_name.client_err, "Signature type"), Some("ed25519"));
        let without = session_to(&sni, "localhost", &strings(&["-brief", "-noservername"]));
        assert_eq!(
            line(&without.client_err, "Signature type"),
            Some("ecdsa_secp256r1_sha256")
        );
    }

    #[test]
    fn ffdhe_groups_reach_the_dhe_suites() {
        let dhe = ["-brief", "-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256"];
        let ran = session(&server("rsa_pss_rsae", &dhe), &strings(&dhe), b"");
        assert_eq!(
            line(&ran.client_err, "Peer Temp Key"),
            Some("DH, 2048 bits")
        );
        let mut client_args = strings(&dhe);
        client_args.extend(strings(&["-groups", "ffdhe3072"]));
        let ran = session(&server("rsa_pss_rsae", &dhe), &client_args, b"");
        assert_eq!(
            line(&ran.client_err, "Peer Temp Key"),
            Some("DH, 3072 bits")
        );
        let mut server_args = dhe.to_vec();
        server_args.extend(["-groups", "ffdhe3072"]);
        let ran = session(&server("rsa_pss_rsae", &server_args), &strings(&dhe), b"");
        assert_eq!(
            line(&ran.client_err, "Peer Temp Key"),
            Some("DH, 3072 bits")
        );
    }

    #[test]
    fn key_logs_of_both_sides_match() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-keylog-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let client_log = dir.join("client.log");
        let server_log = dir.join("server.log");
        let ran = session(
            &server(
                EC,
                &[
                    "-brief",
                    "-keylogfile",
                    server_log.to_str().unwrap_or_default(),
                ],
            ),
            &client(
                EC,
                &["-keylogfile", client_log.to_str().unwrap_or_default()],
            ),
            b"ping\n",
        );
        assert_eq!(ran.client_code, 0, "{}", ran.client_err);
        let lines = |path: &std::path::Path| {
            let mut lines: Vec<String> = std::fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .map(String::from)
                .collect();
            lines.sort();
            lines
        };
        let client = lines(&client_log);
        assert_eq!(client.len(), 6, "{client:?}");
        assert_eq!(client, lines(&server_log));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rev_and_www_answer() {
        let ran = session(
            &server(EC, &["-brief", "-rev"]),
            &client(EC, &["-ign_eof"]),
            b"abc\nCLOSE\n",
        );
        assert_eq!(ran.client_out, "cba\n");
        assert!(ran.server_err.starts_with("CONNECTION ESTABLISHED\n"));
        assert!(ran.server_err.ends_with("CONNECTION CLOSED\n"));
        let ran = session(
            &server(EC, &["-www"]),
            &client(EC, &["-quiet"]),
            b"GET / HTTP/1.0\r\n\r\n",
        );
        assert!(
            ran.client_out.starts_with("HTTP/1.0 200 ok\r\n"),
            "{}",
            ran.client_out
        );
        assert!(ran.server_out.contains("ACCEPT\n"));
    }

    /// A scratch folder for one test.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-{name}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn session_files_resume_in_tls12() {
        let dir = scratch("sessions12");
        let file = dir.join("session.pem");
        let path = file.to_str().unwrap_or_default();
        let (clients, _, _) = sessions_at(
            &server(EC, &["-brief", "-tls1_2"]),
            "127.0.0.1",
            &[
                (client(EC, &["-sess_out", path]), b"".to_vec()),
                (
                    strings(&[
                        "-CAfile",
                        &fixture(&format!("self/{EC}.pem")),
                        "-sess_in",
                        path,
                    ]),
                    b"".to_vec(),
                ),
            ],
        );
        let [(first_code, _, first_err), (code, out, err)] = clients.as_slice() else {
            panic!("two clients");
        };
        assert_eq!(*first_code, 0, "{first_err}");
        // The first handshake was full, the second resumed the saved
        // session, and printed it.
        assert!(first_err.contains("Hash used: SHA256\n"), "{first_err}");
        assert_eq!(*code, 0, "{err}");
        assert!(out.contains("Reused, TLSv1.2, Cipher is "), "{out}");
        assert!(
            out.contains("\nSSL-Session:\n    Protocol  : TLSv1.2\n"),
            "{out}"
        );
        assert!(out.contains("\n    Extended master secret: yes\n"), "{out}");
        assert!(out.contains("\n    Master-Key: "), "{out}");
        let saved = std::fs::read(&file).unwrap_or_default();
        let text = crate::net::session::Session::from_pem(&saved, 0).map(|session| session.text());
        assert!(
            text.is_some_and(|text| text.starts_with(b"SSL-Session:\n    Protocol  : TLSv1.2\n")),
            "{}",
            String::from_utf8_lossy(&saved)
        );
        let (code, _, err) = dispatch(
            &strings(&[
                "s_client",
                "-sess_in",
                dir.join("none.pem").to_str().unwrap_or_default(),
            ]),
            b"",
        );
        assert_eq!((code, err.ends_with("none.pem\n")), (1, true), "{err}");
        assert!(err.starts_with("Can't open session file "), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn early_data_rides_a_saved_tls13_session() {
        let dir = scratch("early");
        let file = dir.join("session.pem");
        let path = file.to_str().unwrap_or_default();
        let early = dir.join("early.txt");
        let _ = std::fs::write(&early, b"GET / HTTP/1.0\r\n\r\n");
        let get = b"GET / HTTP/1.0\r\n\r\n".to_vec();
        let trust = || strings(&["-CAfile", &fixture(&format!("self/{EC}.pem")), "-ign_eof"]);
        let mut first = trust();
        first.extend(strings(&["-sess_out", path]));
        let mut second = trust();
        second.extend(strings(&[
            "-sess_in",
            path,
            "-early_data",
            early.to_str().unwrap_or_default(),
        ]));
        // The second client's stdin ends a request, so that a server that
        // does not take the 0-RTT data as the request closes rather than
        // waits.
        let (clients, _, _) = sessions_at(
            &server(EC, &["-www", "-tls1_3", "-early_data"]),
            "127.0.0.1",
            &[(first, get), (second, b"\r\n\r\n".to_vec())],
        );
        let [(_, first_out, _), (code, out, err)] = clients.as_slice() else {
            panic!("two clients");
        };
        assert!(
            first_out.contains("---\nPost-Handshake New Session Ticket arrived:\nSSL-Session:\n"),
            "{first_out}"
        );
        assert!(
            first_out.contains("    Max Early Data: 16384\n---\nread R BLOCK\n"),
            "{first_out}"
        );
        // The page answers the 0-RTT request: the client sent nothing else.
        assert_eq!(*code, 0, "{err}");
        assert!(out.contains("Reused, TLSv1.3, Cipher is "), "{out}");
        assert!(out.contains("\nEarly data was accepted\n"), "{out}");
        assert!(out.contains("HTTP/1.0 200 ok\r\n"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_certificate_request_reaches_the_client_lines() {
        let verify = ["-Verify", "1", "-CAfile", &fixture("self/ed25519.pem")];
        let mut tls12 = vec!["-tls1_2"];
        tls12.extend(verify);
        let ed25519 = [
            "-cert",
            &fixture("self/ed25519.pem"),
            "-key",
            &fixture("self/ed25519.key"),
        ];
        let ran = session(
            &server(EC, &tls12),
            &client(EC, &["-sigalgs", "ed25519:ecdsa_secp256r1_sha256"])
                .into_iter()
                .chain(strings(&ed25519))
                .collect::<Vec<_>>(),
            b"",
        );
        let requested = line(&ran.client_err, "Requested Signature Algorithms").unwrap_or_default();
        assert!(
            requested.starts_with("ecdsa_secp256r1_sha256:"),
            "{}",
            ran.client_err
        );
        let mut full = strings(&["-CAfile", &fixture(&format!("self/{EC}.pem"))]);
        full.extend(strings(&ed25519));
        full.extend(strings(&["-sigalgs", "ed25519:ecdsa_secp256r1_sha256"]));
        let ran = session(&server(EC, &tls12), &full, b"");
        assert_eq!(
            line(&ran.client_out, "Client Certificate Types"),
            Some("RSA sign, ECDSA sign"),
            "{}",
            ran.client_out
        );
        // The schemes asked for that -sigalgs leaves the client, in the
        // server's order.
        let shared: Vec<&str> = requested
            .split(':')
            .filter(|name| ["ed25519", "ecdsa_secp256r1_sha256"].contains(name))
            .collect();
        assert_eq!(shared.len(), 2, "{requested}");
        assert_eq!(
            line(&ran.client_out, "Shared Requested Signature Algorithms"),
            Some(shared.join(":").as_str())
        );
        assert_eq!(
            line(&ran.client_out, "Requested Signature Algorithms"),
            Some(requested)
        );
    }

    #[test]
    fn a_server_with_no_certificate_serves_its_psk() {
        let psk = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let ran = session(
            &strings(&["-brief", "-nocert", "-psk", psk]),
            &strings(&["-brief", "-psk", psk]),
            b"",
        );
        assert_eq!(ran.client_code, 0, "{}", ran.client_err);
        assert_eq!(line(&ran.client_err, "Protocol version"), Some("TLSv1.3"));
        let ran = session(
            &strings(&["-brief", "-nocert", "-psk", psk]),
            &strings(&["-brief", "-tls1_2", "-psk", psk]),
            b"",
        );
        assert_eq!(ran.client_code, 0, "{}", ran.client_err);
        assert_eq!(line(&ran.client_err, "Protocol version"), Some("TLSv1.2"));
        assert!(
            line(&ran.client_err, "Ciphersuite").is_some_and(|suite| suite.contains("PSK")),
            "{}",
            ran.client_err
        );
        let ran = session(
            &strings(&["-brief", "-nocert"]),
            &strings(&["-brief", "-psk", psk]),
            b"",
        );
        assert_eq!(ran.client_code, 1);
        assert!(ran.server_err.contains("ERROR\n"), "{}", ran.server_err);
    }

    #[test]
    fn tls13_psk_key_exchange_options_reach_the_handshake() {
        let psk = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let group = |server: &[&str], client: &[&str]| {
            let mut server_args = strings(&["-brief", "-nocert", "-tls1_3", "-psk", psk]);
            server_args.extend(strings(server));
            let mut client_args = strings(&["-brief", "-psk", psk]);
            client_args.extend(strings(client));
            let ran = session(&server_args, &client_args, b"");
            assert_eq!(ran.client_code, 0, "{}", ran.client_err);
            let client = ran
                .client_err
                .lines()
                .find(|line| line.starts_with("Negotiated TLS1.3 group"))
                .map(String::from);
            let server = ran
                .server_err
                .lines()
                .find(|line| {
                    line.starts_with("Negotiated TLS1.3 group") || line.starts_with("Peer Temp Key")
                })
                .map(String::from);
            (client, server)
        };
        let both = ["-allow_no_dhe_kex", "-prefer_no_dhe_kex"];
        let none = (
            Some("Negotiated TLS1.3 group NID: 0".to_string()),
            Some("Negotiated TLS1.3 group NID: 0".to_string()),
        );
        assert_eq!(group(&both, &["-allow_no_dhe_kex"]), none);
        // The server must prefer it, and the client allow it.
        assert_ne!(group(&["-allow_no_dhe_kex"], &["-allow_no_dhe_kex"]), none);
        assert_ne!(group(&both, &[]), none);
    }

    #[test]
    fn ccm_suites_are_named_in_tls13() {
        for suite in ["TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256"] {
            let ran = session(
                &server(EC, &["-brief", "-tls1_3", "-ciphersuites", suite]),
                &client(EC, &["-ciphersuites", suite]),
                b"",
            );
            assert_eq!(
                line(&ran.client_err, "Ciphersuite"),
                Some(suite),
                "{}",
                ran.client_err
            );
        }
    }
}
