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
//! `-rev` and `-www` read the client's data as lines of at most 16 KiB,
//! as both oracles do, and answer each as it ends: a peer that sends one
//! endless line costs a line's memory, and `-www` answers the first line
//! that starts with `GET ` without waiting for the rest of the request.
//!
//! `-WWW` and `-HTTP` serve the files of the folder it started in, and
//! none outside it (`net/files.rs`). It listens on TCP, or with `-unix` on
//! a Unix-domain socket, and with `-nbio` its connections do not block.
//!
//! What the TLS library does not expose is left out and listed in
//! docs/research/cli-s-client-server.md: the session block's random
//! fields, renegotiation, and the cache counters other than its sessions,
//! hits and misses.

use std::net::Shutdown;
use std::sync::Arc;
use std::time::Duration;

use oxi_ssl::rand::SystemRng;
use oxi_ssl::tls::{
    AntiReplay, CertifiedKey, ClientAuth, Connection, GroupKind, NamedGroup, ProtocolVersion,
    ServerConfig, SignatureScheme, UnknownName,
};
use oxi_ssl::x509::name::NameOptions;
use oxi_ssl::x509::{Certificate, Purpose, TrustStore};

use super::params::Providers;
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::http::{LINGER, LINGER_BYTES};
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{KeySource, read_file_or_empty};
use crate::keys::pass;
use crate::net::address::{self, Family, HostPort, Unparsed};
use crate::net::chains::{self, Chains, Given};
use crate::net::files::{self, Answer, Root};
use crate::net::hello::{self, Listed, Offer};
use crate::net::input::{self, Event};
use crate::net::keylog::KeyLogFile;
use crate::net::link::{self, Link};
use crate::net::msg::{self, MsgLog, MsgOptions};
use crate::net::names;
use crate::net::options::{self, Settings, Tls};
use crate::net::session::{self, MAX_ID};
use crate::net::socket::Listener;
use crate::net::status::{Source, Stapler};
use crate::net::summary;
use crate::net::verifier::{Checker, Detail, Failure, Verdict};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};
use crate::verification::{
    Stop, Trust, VALIDATION, Validation, certificates, join, load_certificates, load_crls,
    read_file, store_path,
};

pub(super) const SPEC: Spec = Spec {
    command: "s_server",
    usage: "[options]",
    entries: &ENTRIES,
};

const HEAD: [Entry; 132] = [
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
    Entry::opt("unix", Value::Str, "Unix domain socket to accept on"),
    Entry::flag("4", "Use IPv4 only"),
    Entry::flag("6", "Use IPv6 only"),
    Entry::flag("unlink", "For -unix, unlink existing socket first"),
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
        "dcert",
        Value::InFile,
        "Second server certificate file to use (usually for DSA)",
    ),
    Entry::opt(
        "dcertform",
        Value::PemDer,
        "Second server certificate file format (PEM/DER/P12); has no effect",
    ),
    Entry::opt(
        "dcert_chain",
        Value::InFile,
        "second server certificate chain file in PEM format",
    ),
    Entry::opt(
        "dkey",
        Value::InFile,
        "Second private key file to use (usually for DSA)",
    ),
    Entry::opt(
        "dkeyform",
        Value::Format,
        "Second key file format (DER/PEM)",
    ),
    Entry::opt(
        "dpass",
        Value::Str,
        "Second private key and cert file pass phrase source",
    ),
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
    Entry::flag(
        "servername_fatal",
        "On servername mismatch send fatal alert (default warning alert)",
    ),
    Entry::flag("crlf", "Convert LF from terminal into CRLF"),
    Entry::flag("quiet", "No server output"),
    Entry::flag(
        "no_resume_ephemeral",
        "Disable caching and tickets if ephemeral (EC)DH is used",
    ),
    Entry::flag("WWW", "Respond to a 'GET with the file ./path"),
    Entry::flag("HTTP", "Like -WWW but ./path includes HTTP headers"),
    Entry::flag(
        "http_server_binmode",
        "opening files in binary mode when acting as http server (-WWW and -HTTP)",
    ),
    Entry::flag("no_ca_names", "Disable TLS Extension CA Names"),
    Entry::flag("no_dhe", "Disable ephemeral DH"),
    Entry::flag(
        "ignore_unexpected_eof",
        "Do not treat lack of close_notify from a peer as an error",
    ),
    Entry::flag("nbio", "Use non-blocking IO"),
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
    Entry::Section("OCSP options"),
    Entry::flag(
        "status",
        "Provide certificate status response if requested, for server cert only",
    ),
    Entry::flag(
        "status_all",
        "Provide certificate status response(s) if requested, for the whole chain",
    ),
    Entry::flag(
        "status_verbose",
        "Print more output in certificate status callback",
    ),
    Entry::opt(
        "status_timeout",
        Value::NonNegative,
        "Status request responder timeout",
    ),
    Entry::opt("status_url", Value::Str, "Status request fallback URL"),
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
    Entry::opt(
        "status_file",
        Value::InFile,
        "File containing DER encoded OCSP Response (can be specified multiple times)",
    ),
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
    Entry::flag("msg", "Show protocol messages"),
    Entry::opt(
        "msgfile",
        Value::OutFile,
        "File to send output of -msg or -trace, instead of stdout",
    ),
    Entry::opt("keylogfile", Value::OutFile, "Write TLS secrets to file"),
    Entry::opt(
        "keymatexport",
        Value::Str,
        "Export keying material using label",
    ),
    Entry::opt(
        "keymatexportlen",
        Value::Positive,
        "Export len bytes of keying material; default 20",
    ),
    Entry::Section("Server identity options"),
    Entry::opt("psk_identity", Value::Str, "PSK identity to expect"),
    Entry::opt("psk_hint", Value::Str, "PSK identity hint to use"),
    Entry::opt("psk", Value::Str, "PSK in hex (without 0x)"),
    Entry::opt(
        "psk_session",
        Value::InFile,
        "File to read PSK SSL session from",
    ),
    Entry::opt("context", Value::Str, "Set session ID context"),
    Entry::opt(
        "id_prefix",
        Value::Str,
        "Generate SSL/TLS session IDs prefixed by arg",
    ),
    Entry::flag("no_cache", "Disable session cache"),
    Entry::Section("Protocol and version options"),
    Entry::opt(
        "max_early_data",
        Value::NonNegative,
        "The maximum number of bytes of early data as advertised in tickets",
    ),
    Entry::opt(
        "recv_max_early_data",
        Value::NonNegative,
        "The maximum number of bytes of early data (hard limit)",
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
    Entry::Section("Random state options"),
    random::RAND,
    random::WRITERAND,
    Entry::Section("TLS/SSL options"),
    Entry::flag("no_ssl3", "Just disable SSLv3"),
    Entry::flag("no_tls1", "Just disable TLSv1"),
    Entry::flag("no_tls1_1", "Just disable TLSv1.1"),
    Entry::flag("no_tls1_2", "Just disable TLSv1.2"),
    Entry::flag("no_tls1_3", "Just disable TLSv1.3"),
    Entry::flag("bugs", "Turn on SSL bug compatibility"),
    Entry::flag(
        "no_tx_cert_comp",
        "Disable sending TLSv1.3 compressed certificates",
    ),
    Entry::flag(
        "no_rx_cert_comp",
        "Disable receiving TLSv1.3 compressed certificates",
    ),
    Entry::flag("no_ticket", "Disable use of TLS session tickets"),
    Entry::flag("serverpref", "Use server's cipher preferences"),
    Entry::flag("no_renegotiation", "Disable all renegotiation."),
    Entry::flag(
        "no_resumption_on_reneg",
        "Disallow session resumption on renegotiation",
    ),
    Entry::flag(
        "no_legacy_server_connect",
        "Disallow initial connection to servers that don't support RI",
    ),
    Entry::flag(
        "prioritize_chacha",
        "Prioritize ChaCha ciphers when preferred by clients",
    ),
    Entry::flag(
        "strict",
        "Enforce strict certificate checks as per TLS standard",
    ),
    Entry::opt(
        "max_send_frag",
        Value::Positive,
        "Maximum Size of send frames ",
    ),
    Entry::opt(
        "split_send_frag",
        Value::Positive,
        "Size used to split data for encrypt pipelines",
    ),
    Entry::opt(
        "max_pipelines",
        Value::Positive,
        "Maximum number of encrypt/decrypt pipelines to be used",
    ),
    Entry::opt(
        "read_buf",
        Value::Positive,
        "Default read buffer size to be used for connections",
    ),
    Entry::opt(
        "record_padding",
        Value::Str,
        "Block size to pad (D)TLS 1.3 records to.",
    ),
    Entry::opt(
        "sigalgs",
        Value::Str,
        "Signature algorithms to support (colon-separated list)",
    ),
    Entry::opt(
        "client_sigalgs",
        Value::Str,
        "Signature algorithms to support for client certificate authentication (colon-separated list)",
    ),
    Entry::opt(
        "named_curve",
        Value::Str,
        "Elliptic curve used for ECDHE (server-side only)",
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

const TAIL: [Entry; 5] = [
    Entry::Section("Provider options"),
    Entry::opt(
        "provider-path",
        Value::Str,
        "Provider load path (must be before 'provider' argument if required)",
    ),
    Entry::opt(
        "provider",
        Value::Str,
        "Provider to load (can be specified multiple times)",
    ),
    Entry::opt(
        "provparam",
        Value::Str,
        "Set a provider key-value parameter",
    ),
    Entry::opt(
        "propquery",
        Value::Str,
        "Property query used when fetching algorithms",
    ),
];

const ENTRIES: [Entry; 179] = join(&[&HEAD, &chains::SERVER_ENTRIES, &VALIDATION, &TAIL]);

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
    /// `-unix`.
    unix: Option<&'a [u8]>,
    /// `-unlink`.
    unlink: bool,
    /// `-4` or `-6`, the last given.
    family: Family,
    /// `-WWW` or `-HTTP`.
    files: Option<files::Mode>,
    /// `-http_server_binmode`.
    binmode: bool,
    /// `-no_ca_names`.
    no_ca_names: bool,
    /// `-no_dhe`.
    no_dhe: bool,
    /// `-no_resume_ephemeral`.
    no_resume_ephemeral: bool,
    providers: Providers,
    cert: Option<&'a [u8]>,
    key: Option<&'a [u8]>,
    cert2: Option<&'a [u8]>,
    key2: Option<&'a [u8]>,
    cert_chain: Option<&'a [u8]>,
    keyform: Option<FileFormat>,
    pass: Option<&'a [u8]>,
    /// `-dcert`, `-dkey`, `-dcert_chain`, `-dkeyform` and `-dpass`: a
    /// second certificate beside the first, which the client's schemes
    /// choose between.
    dcert: Option<&'a [u8]>,
    dkey: Option<&'a [u8]>,
    dcert_chain: Option<&'a [u8]>,
    dkeyform: Option<FileFormat>,
    dpass: Option<&'a [u8]>,
    nocert: bool,
    servername: Option<&'a [u8]>,
    /// `-servername_fatal`: refuse an unknown name, where the oracle
    /// otherwise warns of it in TLS 1.2.
    servername_fatal: bool,
    verify: Option<(i64, bool)>,
    names: NameOptions,
    trust: Trust<'a>,
    /// The separate stores, `-build_chain`, `-crl_download` and the
    /// extended certificates.
    chains: Chains<'a>,
    validation: Validation,
    crls: Vec<&'a [u8]>,
    return_error: bool,
    verify_quiet: bool,
    tls: Tls<'a>,
    /// `-msg` and `-msgfile`.
    msg: MsgOptions,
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
    /// `-status` and the options that turn it on.
    status: StatusOptions<'a>,
    /// The session cache's options, `-recv_max_early_data` and
    /// `-psk_session`.
    sessions: SessionOptions<'a>,
    args: &'a [Vec<u8>],
}

/// The options of the server's sessions: its cache, its 0-RTT limit, and
/// the session file of its TLS 1.3 key.
#[derive(Default)]
struct SessionOptions<'a> {
    /// `-context`: the session ID context, which the `-www` page shows.
    /// The oracle takes 32 bytes at most, and fails every connection of a
    /// longer one.
    context: Option<&'a [u8]>,
    /// `-id_prefix`: the start of each session ID and stateful ticket.
    id_prefix: Option<&'a [u8]>,
    /// `-no_cache`.
    no_cache: bool,
    /// `-recv_max_early_data`.
    recv_max_early_data: Option<i64>,
    /// `-psk_session`.
    psk_session: Option<&'a [u8]>,
}

impl SessionOptions<'_> {
    /// Whether `-context` is longer than the 32 bytes the oracle takes.
    fn context_too_long(&self) -> bool {
        self.context.is_some_and(|context| context.len() > MAX_ID)
    }
}

/// The OCSP stapling options: any of them turns stapling on.
#[derive(Default)]
struct StatusOptions<'a> {
    on: bool,
    all: bool,
    verbose: bool,
    timeout: Option<i64>,
    url: Option<crate::http::Url>,
    files: Vec<&'a [u8]>,
    /// `-proxy` and `-no_proxy`, which alone do not turn stapling on.
    proxy: Option<&'a [u8]>,
    no_proxy: Option<&'a [u8]>,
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

    /// What a connection that completed its handshake prints: under
    /// `-rev` the oracle's full output prints the `-brief` lines.
    fn connection_output(&self) -> Output {
        match self.output() {
            Output::Full if self.rev => Output::Brief,
            output => output,
        }
    }
}

/// Runs `s_server`, then writes `-writerand`'s file, whatever the exit.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    start(args, None, io)
}

/// Runs `s_server` on a listener the caller has bound, as the tests do, so
/// no other program can take the port between its choice and the bind.
#[cfg(test)]
fn serve_on(listener: std::net::TcpListener, args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    start(args, Some(Listener::Tcp(listener)), io)
}

fn start(args: &[Vec<u8>], listener: Option<Listener>, io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = server(args, listener, &mut random, io);
    random.finish(code, io)
}

fn server(
    args: &[Vec<u8>],
    listener: Option<Listener>,
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> u8 {
    let mut request = match parse(args, random, io) {
        Ok(request) => request,
        Err(Stop(code)) => return code,
    };
    let msg = request.msg.log();
    let setup = match prepare(&request, random, msg, io) {
        Ok(setup) => setup,
        Err(Stop(code)) => return code,
    };
    let bound = listener.map_or_else(
        || match request.unix {
            Some(path) => address::listen_unix(&crate::opts::path(path), request.unlink),
            None => address::listen(&request.target, request.family),
        },
        Ok,
    );
    match bound {
        Ok(listener) => serve(&request, &setup, &listener, io),
        Err(error) => {
            // The oracle prints only its error stack, which says the same.
            say!(
                io.stderr,
                format!("unable to bind socket: {}", super::strerror(&error))
            );
            if request.output() == Output::Full {
                for line in Counters::new(&request).lines() {
                    say!(io.stdout, line);
                }
            }
            0
        }
    }
}

fn parse<'a>(
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<Request<'a>, Stop> {
    let mut request = Request {
        target: HostPort {
            host: String::new(),
            port: address::DEFAULT_PORT.to_string(),
        },
        unix: None,
        unlink: false,
        family: Family::Any,
        files: None,
        binmode: false,
        no_ca_names: false,
        no_dhe: false,
        no_resume_ephemeral: false,
        providers: Providers::default(),
        cert: None,
        key: None,
        cert2: None,
        key2: None,
        cert_chain: None,
        keyform: None,
        pass: None,
        dcert: None,
        dkey: None,
        dcert_chain: None,
        dkeyform: None,
        dpass: None,
        nocert: false,
        servername: None,
        servername_fatal: false,
        verify: None,
        names: NameOptions::new(),
        trust: Trust::default(),
        chains: Chains::default(),
        validation: Validation::new()?,
        crls: Vec::new(),
        return_error: false,
        verify_quiet: false,
        tls: Tls::server(),
        msg: MsgOptions::default(),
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
        status: StatusOptions::default(),
        sessions: SessionOptions::default(),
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
        if random.take(name, Some(value)) {
            continue;
        }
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
    match request.msg.option(name, value) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(line) => {
            say!(io.stderr, line);
            return Err(Stop(1));
        }
    }
    if request.validation.option("s_server", name, value, io)?
        || request.trust.option(name, value)
        || request.chains.option("s_server", name, value, io)?
    {
        return Ok(());
    }
    // A key that is not hex is refused as the option is read.
    if name == "psk" && !value.iter().all(u8::is_ascii_hexdigit) {
        say!(io.stderr, b"Not a hex number '", value, b"'");
        return Err(Stop(1));
    }
    if request.tls.option(name, value) {
        // Conflicting protocol flags end the command as the second is read.
        if let Some(line) = request.tls.conflict() {
            say!(io.stderr, line);
            return Err(Stop(1));
        }
        return Ok(());
    }
    let number = || crate::verification::number(value);
    match name {
        "unix" => request.unix = Some(value),
        "unlink" => request.unlink = true,
        "4" => request.family = Family::V4,
        "6" => request.family = Family::V6,
        "WWW" => request.files = Some(files::Mode::Www),
        "HTTP" => request.files = Some(files::Mode::Http),
        "http_server_binmode" => request.binmode = true,
        "no_ca_names" => request.no_ca_names = true,
        "no_dhe" => request.no_dhe = true,
        "no_resume_ephemeral" => request.no_resume_ephemeral = true,
        "provider" => request
            .providers
            .load("s_server", value, io)
            .map_err(Stop)?,
        "propquery" => request.providers.query(value),
        "provparam" => {
            request
                .providers
                .take("s_server", "provparam", value, io)
                .map_err(Stop)?;
        }
        "port" => request.target.port = String::from_utf8_lossy(value).into_owned(),
        "accept" => {
            request.target = match HostPort::parse(value) {
                // A bare number is a port.
                Ok(target) if !value.contains(&b':') => HostPort {
                    host: String::new(),
                    port: target.host,
                },
                Ok(target) => target,
                // Refused as the option is read, as both oracles refuse it.
                Err(Unparsed::Malformed) => {
                    say!(
                        io.stderr,
                        "s_server: -accept argument malformed or ambiguous"
                    );
                    return Err(Stop(1));
                }
                Err(Unparsed::NotText) => request.target.clone(),
            };
        }
        "cert" => request.cert = Some(value),
        "key" => request.key = Some(value),
        "cert2" => request.cert2 = Some(value),
        "key2" => request.key2 = Some(value),
        "cert_chain" => request.cert_chain = Some(value),
        "keyform" => request.keyform = FileFormat::parse(value).ok(),
        "pass" => request.pass = Some(value),
        "dcert" => request.dcert = Some(value),
        "dkey" => request.dkey = Some(value),
        "dcert_chain" => request.dcert_chain = Some(value),
        "dkeyform" => request.dkeyform = FileFormat::parse(value).ok(),
        "dpass" => request.dpass = Some(value),
        "nocert" => request.nocert = true,
        "servername" => request.servername = Some(value),
        "servername_fatal" => request.servername_fatal = true,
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
        "context" => request.sessions.context = Some(value),
        "id_prefix" => request.sessions.id_prefix = Some(value),
        "no_cache" => request.sessions.no_cache = true,
        "recv_max_early_data" => request.sessions.recv_max_early_data = Some(number()),
        "psk_session" => request.sessions.psk_session = Some(value),
        "status" => request.status.on = true,
        "status_all" => {
            request.status.on = true;
            request.status.all = true;
        }
        "status_verbose" => {
            request.status.on = true;
            request.status.verbose = true;
        }
        "status_timeout" => {
            request.status.on = true;
            request.status.timeout = Some(number());
        }
        "status_url" => {
            request.status.on = true;
            request.status.url = Some(crate::http::Url::parse(value).ok_or_else(|| {
                say!(io.stderr, "Error parsing -status_url argument");
                Stop(1)
            })?);
        }
        "proxy" => request.status.proxy = Some(value),
        "no_proxy" => request.status.no_proxy = Some(value),
        "status_file" => {
            request.status.on = true;
            request.status.files.push(value);
        }
        // `-certform` and `-CRLform` change nothing: both read PEM or DER.
        _ => {}
    }
    Ok(())
}

/// What the connections share once the command line is set up.
struct Setup {
    config: Option<Arc<ServerConfig>>,
    checker: Option<Arc<Checker>>,
    /// The extended certificates' checks, printed as each handshake makes
    /// them.
    checks: Option<Arc<chains::Checks>>,
    settings: Settings,
    /// The schemes the default certificate's key signs with.
    own_schemes: Vec<SignatureScheme>,
    /// `-msg`'s callback.
    msg: Option<Arc<MsgLog>>,
    /// `-status`'s stapler.
    stapler: Option<Arc<Stapler>>,
    /// The folder `-WWW` and `-HTTP` serve.
    root: Option<Root>,
    /// The certificate of `-psk_session`'s session and the result of its
    /// check, which the oracle prints as the client's when the client takes
    /// the session's key.
    psk_peer: Option<(Certificate, u64)>,
    /// The name `-servername` serves the second certificate for, when
    /// there is one, which the oracle's servername callback prints of each
    /// ClientHello.
    second_name: Option<String>,
}

impl Setup {
    /// The client's certificate as the oracle prints it: the session
    /// file's, when `connection` resumed TLS 1.3 on `-psk_session`'s key,
    /// which only that session gives one; else the one the client sent or
    /// its session kept.
    fn client_certificate<'a>(&'a self, connection: &'a Connection) -> Option<&'a Certificate> {
        match self.psk_peer(connection) {
            Some((peer, _)) => Some(peer),
            None => connection.peer_certificates().first(),
        }
    }

    /// The text of the check of the client's certificate as `-brief` names
    /// it: the session file's result when `connection` resumed on
    /// `-psk_session`'s key, else the failure `verdict` found; `None` for
    /// one that passed.
    fn client_failure(
        &self,
        connection: &Connection,
        verdict: Option<&Verdict>,
    ) -> Option<&'static str> {
        match self.psk_peer(connection) {
            Some(&(_, code)) => (code != 0).then(|| session::verify_text(code)),
            None => verdict
                .and_then(|verdict| verdict.failure)
                .map(|failure| failure.text),
        }
    }

    /// `-psk_session`'s certificate and check, when `connection` resumed
    /// TLS 1.3 on its key.
    fn psk_peer(&self, connection: &Connection) -> Option<&(Certificate, u64)> {
        let external = connection.is_resumed()
            && connection.psk_identity().is_some()
            && connection.protocol_version() == Some(ProtocolVersion::Tls13);
        self.psk_peer.as_ref().filter(|_| external)
    }
}

/// An anti-replay record that resumes every ticket again, for
/// `-no_anti_replay`.
struct NoAntiReplay;

impl AntiReplay for NoAntiReplay {
    fn first_use(
        &self,
        _ticket: &[u8; 32],
        _expires: oxi_ssl::tls::UnixTime,
        _now: oxi_ssl::tls::UnixTime,
    ) -> bool {
        true
    }
}

/// The key file `path`, in `format`, under `passphrase`.
fn key_source<'a>(
    path: &'a [u8],
    format: Option<FileFormat>,
    passphrase: Option<&'a [u8]>,
) -> KeySource<'a> {
    KeySource {
        path: Some(path),
        format,
        description: None,
        passphrase,
    }
}

/// A key file and a certificate file, named in the messages with
/// `prefix`: "server certificate" or "second server certificate", and the
/// key `prefix` and "private key", but for `-dcert`'s, which the oracle
/// calls "second certificate private key". The key goes from the file
/// into the private key, which wipes it, and from there into the certified
/// key once the chain is set ([`Given::finish`]).
fn identity(
    (source, key_name): (KeySource<'_>, &str),
    cert: &[u8],
    chain_file: Option<&[u8]>,
    prefix: &str,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<Given, Stop> {
    let private = source
        .private_key_as(key_name, codecs, io)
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
    let chain = match chain_file {
        Some(name) => Some(load_certificates(
            name,
            &format!("certificates of {prefix} chain"),
            io,
        )?),
        None => None,
    };
    Ok(Given {
        leaf,
        chain,
        key: private,
        build: false,
        build_from_store: false,
    })
}

/// `given` with its chain set from `store` ([`Given::finish`]), as a
/// certified key: `error building certificate chain` when `-build_chain`
/// finds no chain, `error setting private key` for a key that is not the
/// certificate's.
fn certified_key(given: Given, store: &TrustStore, io: &mut Io<'_>) -> Result<CertifiedKey, Stop> {
    let loaded = given.finish(store);
    let Some(chain) = loaded.chain else {
        say!(io.stderr, "error building certificate chain");
        return Err(Stop(1));
    };
    CertifiedKey::new(chain, loaded.key).map_err(|_| {
        say!(io.stderr, "error setting private key");
        Stop(1)
    })
}

/// The certificates whose subjects a certificate request names: those of
/// `-CAfile`, as the oracle's request names them. A folder and a file past
/// 16 MiB name none. The trust store reads the file first, and both oracles
/// stop there, as this does, for a folder, `/dev/zero`, a FIFO of zeros and
/// a long file of zeros; they read a long file to its end, finding the
/// certificates it starts with, where this stops at the store too.
fn requested_authorities(name: &[u8]) -> Vec<Certificate> {
    read_file_or_empty(&store_path(name))
        .map(|bytes| certificates(&bytes))
        .unwrap_or_default()
}

fn prepare(
    request: &Request<'_>,
    random: &RandomState,
    msg: Option<Arc<MsgLog>>,
    io: &mut Io<'_>,
) -> Result<Setup, Stop> {
    random.load(io).map_err(Stop)?;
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
    let dpassphrase = match request.dpass {
        Some(source) => {
            pass::fetch("s_server", Some(source), None, pass::PASSWORD_FAILURE, io)
                .map_err(|_| Stop(1))?
                .input
        }
        None => None,
    };
    let passphrase_bytes = passphrase.as_deref().map(Vec::as_slice);
    let codecs = request.providers.codecs();
    let extended = request.chains.load_extended(io)?;
    let build = request.chains.build;
    let mut main = None;
    if !request.nocert {
        let cert = request.cert.unwrap_or(b"server.pem");
        let key = request.key.unwrap_or(cert);
        main = Some(identity(
            (
                key_source(key, request.keyform, passphrase_bytes),
                "server certificate private key",
            ),
            cert,
            request.cert_chain,
            "server certificate",
            &codecs,
            io,
        )?);
    }
    let mut dcert = None;
    if let Some(cert) = request.dcert {
        let key = request.dkey.unwrap_or(cert);
        dcert = Some(identity(
            (
                key_source(
                    key,
                    request.dkeyform,
                    dpassphrase.as_deref().map(Vec::as_slice),
                ),
                "second certificate private key",
            ),
            cert,
            request.dcert_chain,
            "second server certificate",
            &codecs,
            io,
        )?);
    }
    drop(dpassphrase);
    // The oracle loads no second certificate under -nocert.
    let mut second = None;
    if request.servername.is_some() && !request.nocert {
        let cert = request.cert2.unwrap_or(b"server2.pem");
        let key = request.key2.unwrap_or(cert);
        second = Some(identity(
            (
                key_source(key, request.keyform, passphrase_bytes),
                "second server certificate private key",
            ),
            cert,
            None,
            "second server certificate",
            &codecs,
            io,
        )?);
    }
    drop(passphrase);
    let mut crls = Vec::new();
    for name in &request.crls {
        request.providers.store_opens(name, "CRL", io)?;
        crls.push(load_crls(name, "CRL", io)?);
    }
    // The oracle makes its TLS context here, which fails with no line of
    // its own when the providers loaded hold none of its algorithms.
    if !request.providers.fetch() {
        return Err(Stop(1));
    }
    let settings = request.tls.settings().map_err(|line| {
        say!(io.stderr, line);
        Stop(1)
    })?;
    request.tls.fragments("s_server").map_err(|line| {
        say!(io.stderr, line);
        Stop(1)
    })?;
    let alpn = match request.tls.alpn {
        Some(value) => Some(names::alpn(value).ok_or(Stop(1))?),
        None => None,
    };
    if let Some(prefix) = request.sessions.id_prefix {
        if prefix.len() >= MAX_ID {
            say!(
                io.stderr,
                "warning: id_prefix is too long, only one new session will be possible"
            );
        }
        say!(io.stderr, "id_prefix '", prefix, "' set.");
    }
    // The trust store, which fails with no line of the oracle's own, then
    // the separate stores.
    let trust = Trust {
        ca_file: request.trust.ca_file,
        ca_path: request.trust.ca_path,
        ca_store: request.trust.ca_store,
        no_ca_file: request.trust.no_ca_file,
        no_ca_path: request.trust.no_ca_path,
        trusted: None,
        crls: crls.clone(),
    };
    let store = trust.load().map_err(|_| Stop(1))?;
    // 4.1.1 downloads CRLs for a check against a store of `-verifyCA*`
    // alone, and passes over `-CRL`'s then, as `s_client` does.
    let crl_download = request.chains.crl_download && request.chains.verify_given();
    if crl_download {
        crls.clear();
    }
    let (verify_store, chain_store) =
        request
            .chains
            .load_stores(&crls, "Error loading store locations", io)?;
    // 4.1.1 sets up its second context for `-servername` here.
    if request.output() == Output::Full && second.is_some() {
        say!(io.stdout, "Setting secondary ctx parameters");
    }
    // `-no_dhe` loads no DH parameters; DHE still runs in the RFC 7919
    // groups, as the oracle's does, so the line alone goes.
    if request.output() == Output::Full && !request.no_dhe {
        say!(io.stdout, "Using default temp DH parameters");
    }
    // Then each certificate's chain is completed from the chain store, or
    // the trust store without one.
    let own_store = chain_store.as_ref().unwrap_or(&store);
    let with_build = |given: Given| Given { build, ..given };
    let mut certified = Vec::with_capacity(2);
    for given in main.into_iter().chain(dcert) {
        certified.push(certified_key(with_build(given), own_store, io)?);
    }
    let second = match second {
        Some(given) => Some(certified_key(with_build(given), own_store, io)?),
        None => None,
    };
    let extended: Vec<chains::Loaded> = extended
        .into_iter()
        .map(|given| given.finish(own_store))
        .collect();
    let checks = (!extended.is_empty())
        .then(|| Arc::new(chains::Checks::new(&extended, request.names.flags())));
    let extended = extended
        .into_iter()
        .map(chains::Loaded::extended)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            say!(io.stderr, "error setting private key");
            Stop(1)
        })?;
    let psk_session = match request.sessions.psk_session {
        Some(name) => {
            let now = u64::try_from(crate::verification::now()).unwrap_or(0);
            Some(session::psk_session(name, now).map_err(|line| {
                say!(io.stderr, line);
                Stop(1)
            })?)
        }
        None => None,
    };
    let stapler = request.status.on.then(|| {
        let source = if request.status.files.is_empty() {
            Source::Responder {
                fallback: request.status.url.clone(),
                timeout: request
                    .status
                    .timeout
                    .map(|seconds| Duration::from_secs(u64::try_from(seconds).unwrap_or(0))),
                proxy: request.status.proxy.map(<[u8]>::to_vec),
                no_proxy: request.status.no_proxy.map(<[u8]>::to_vec),
            }
        } else {
            Source::Files(
                request
                    .status
                    .files
                    .iter()
                    .map(|name| name.to_vec())
                    .collect(),
            )
        };
        Arc::new(Stapler::new(
            source,
            request.status.all,
            request.status.verbose,
            &store,
        ))
    });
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
    let validation = request.validation.clone();
    let checker = request.verify.map(|_| {
        Arc::new(
            Checker::new(
                verify_store.unwrap_or(store),
                validation,
                Purpose::SslClient,
                request.return_error,
                detail,
                request.names.flags(),
            )
            .crl_download(crl_download)
            .depth(
                request
                    .verify
                    .map(|(depth, _)| usize::try_from(depth).unwrap_or(0)),
            ),
        )
    });
    let own_schemes = certified
        .first()
        .map(|key| key.schemes().to_vec())
        .unwrap_or_default();
    let mut builder = ServerConfig::builder(certified);
    let mut second_name = None;
    if let (Some(name), Some(second)) = (request.servername, second) {
        let name = String::from_utf8_lossy(name).into_owned();
        builder = builder
            .certificates_for_name(&name, vec![second])
            .unknown_name(if request.servername_fatal {
                UnknownName::Refuse
            } else {
                UnknownName::Warn
            });
        second_name = Some(name);
    }
    builder = options::server(&settings, &request.tls, builder);
    if let Some(alpn) = &alpn {
        let protocols: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
        builder = builder.alpn_protocols(&protocols);
    }
    if let Some(keylog) = keylog {
        builder = builder.key_log(keylog);
    }
    if let Some(log) = &msg {
        builder = builder.message_callback(log.clone());
    }
    if let Some(psk) = psk {
        builder = builder.psk(psk);
    }
    // A TLS 1.2 session gives no TLS 1.3 key, and the oracle passes it
    // over.
    // The oracle's server passes over a session past its timeout too.
    let identity = request.tls.psk_identity.unwrap_or(b"Client_identity");
    let now = u64::try_from(crate::verification::now()).unwrap_or(0);
    if let Some(psk) = psk_session
        .as_ref()
        .filter(|session| !session.expired_at(now))
        .and_then(|session| session.external_psk(identity))
    {
        builder = builder.tls13_psk(psk);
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
    // A request for a client certificate names the authorities of
    // `-CAfile`, as the oracle's does, unless `-no_ca_names`.
    if request.verify.is_some() && !request.no_ca_names {
        let authorities = request
            .trust
            .ca_file
            .map(requested_authorities)
            .unwrap_or_default();
        if !authorities.is_empty() {
            builder = builder.certificate_authorities(&authorities);
        }
    }
    builder = builder.resume_ephemeral(!request.no_resume_ephemeral);
    // `-max_early_data` sets what tickets allow, with or without
    // `-early_data`, which takes the data; `-recv_max_early_data` limits
    // what is taken or skipped apart from it, to OpenSSL's 16,384 bytes
    // unless given.
    let most = request
        .max_early_data
        .unwrap_or(if request.early_data { 16384 } else { 0 });
    let recv = request.sessions.recv_max_early_data.unwrap_or(16384);
    builder = builder
        .max_early_data(u32::try_from(most).unwrap_or(u32::MAX))
        .recv_max_early_data(u32::try_from(recv).unwrap_or(u32::MAX))
        .accept_early_data(request.early_data);
    if request.early_data && request.no_anti_replay {
        builder = builder.anti_replay(Arc::new(NoAntiReplay));
    }
    // `-no_ticket` makes TLS 1.3's tickets stateful and TLS 1.2's none;
    // `-no_cache` keeps no session, which leaves those stateful tickets
    // none either.
    builder = builder
        .stateful_tickets(request.tls.no_ticket)
        .session_cache_size(if request.sessions.no_cache {
            0
        } else {
            SESSION_CACHE - 1
        });
    if let Some(prefix) = request.sessions.id_prefix {
        builder = builder.session_id_prefix(prefix);
    }
    if request.stateless {
        builder = builder.hello_retry_cookie(true);
    }
    if let Some(stapler) = &stapler {
        builder = builder.ocsp_stapler(stapler.clone());
    }
    if let Some(checks) = &checks {
        builder = builder.extended_certificates(extended, checks.clone());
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
    let root = match request.files {
        Some(_) => Some(
            std::env::current_dir()
                .and_then(Root::new)
                .map_err(|_| Stop(1))?,
        ),
        None => None,
    };
    Ok(Setup {
        config,
        checker,
        checks,
        settings,
        own_schemes,
        msg,
        stapler,
        root,
        psk_peer: psk_session.and_then(|session| {
            session
                .peer()
                .map(|peer| (peer.clone(), session.verify_result()))
        }),
        second_name,
    })
}

/// The counters the oracle prints when it ends and on its `-www` page.
struct Counters {
    accepts: usize,
    finished: usize,
    hits: usize,
    misses: usize,
    /// The sessions the server's cache holds, by session ID or stateful
    /// ticket.
    items: usize,
    /// The sessions clients offered that the cache held expired.
    timeouts: usize,
    /// The sessions the cache pushed out to make room.
    overflows: usize,
    /// The size the oracle's cache is given and prints: `s_server`'s 128,
    /// or OpenSSL's default of 20,480 under `-no_cache`, which sets no
    /// size.
    allowed: usize,
}

impl Counters {
    fn new(request: &Request<'_>) -> Self {
        Self {
            accepts: 0,
            finished: 0,
            hits: 0,
            misses: 0,
            items: 0,
            timeouts: 0,
            overflows: 0,
            allowed: if request.sessions.no_cache {
                20_480
            } else {
                SESSION_CACHE
            },
        }
    }

    fn lines(&self) -> Vec<String> {
        vec![
            format!("{:4} items in the session cache", self.items),
            "   0 client connects (SSL_connect())".to_string(),
            "   0 client renegotiates (SSL_connect())".to_string(),
            "   0 client connects that finished".to_string(),
            format!("{:4} server accepts (SSL_accept())", self.accepts),
            "   0 server renegotiates (SSL_accept())".to_string(),
            format!("{:4} server accepts that finished", self.finished),
            format!("{:4} session cache hits", self.hits),
            format!("{:4} session cache misses", self.misses),
            format!("{:4} session cache timeouts", self.timeouts),
            "   0 callback cache hits".to_string(),
            format!(
                "{:4} cache full overflows ({} allowed)",
                self.overflows, self.allowed
            ),
        ]
    }

    /// Reads the counts the server's session cache keeps.
    fn read_cache(&mut self, config: &ServerConfig) {
        self.items = config.session_cache_len();
        self.timeouts = config.session_cache_timeouts();
        self.overflows = config.session_cache_overflows();
    }
}

/// The size of `s_server`'s session cache. The oracle's holds one session
/// fewer, 127, and pushes the oldest out for the 128th, so the TLS
/// library's cache is given that many.
const SESSION_CACHE: usize = 128;

fn serve(request: &Request<'_>, setup: &Setup, listener: &Listener, io: &mut Io<'_>) -> u8 {
    let output = request.output();
    if output == Output::Full {
        if request.target.port.parse::<u16>().ok() == Some(0) {
            match listener.local_addr() {
                Some(address) => say!(io.stdout, format!("ACCEPT {address}")),
                None => say!(io.stdout, "ACCEPT"),
            }
        } else {
            say!(io.stdout, "ACCEPT");
        }
    }
    let _ = io.stdout.flush();
    let (events, received) = input::channel();
    let mut pending = input::pump_stdin(io, &events);
    let mut counters = Counters::new(request);
    let mut served = 0i64;
    let mut id = 0u64;
    let code = loop {
        if request.naccept.is_some_and(|most| served >= most) {
            break 0;
        }
        let socket = accept(|| listener.accept());
        if request.tls.nbio && socket.set_nonblocking(true).is_err() {
            break 1;
        }
        served += 1;
        id += 1;
        let Ok(reader) = socket.try_clone() else {
            break 1;
        };
        let ended = std::thread::scope(|scope| {
            let stop = Arc::new(input::StopReading::default());
            input::pump_socket(scope, id, reader, events.clone(), Arc::clone(&stop));
            let mut link = Link::new(id, socket, &received, std::mem::take(&mut pending), stop);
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
        if let Some(config) = &setup.config {
            counters.read_cache(config);
        }
        for line in counters.lines() {
            say!(io.stdout, line);
        }
    }
    let _ = io.stdout.flush();
    code
}

/// How long the server waits after a failed accept before the next.
const ACCEPT_PAUSE: Duration = Duration::from_millis(10);

/// The next connection `accept` gives. A failed accept is passed over:
/// accept(2) hands out the network errors pending on a new connection and
/// a connection reset while it waited, and says to accept again. A pause
/// keeps a lasting failure, such as no descriptors left, from spinning.
fn accept<T>(mut accept: impl FnMut() -> std::io::Result<T>) -> T {
    loop {
        match accept() {
            Ok(socket) => return socket,
            Err(_) => std::thread::sleep(ACCEPT_PAUSE),
        }
    }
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
    // The oracle sets the session ID context on each connection, and with
    // one over 32 bytes closes it before a byte of TLS, and before it
    // counts the connection; `-www` says nothing of it.
    if request.sessions.context_too_long() {
        if !request.www {
            say!(io.stderr, "Error setting session id context");
            if output == Output::Full {
                say!(io.stdout, "shutting down SSL");
                say!(io.stdout, "CONNECTION CLOSED");
            }
        }
        return Ended::Next;
    }
    counters.accepts += 1;
    let Some(config) = &setup.config else {
        closed_with_error(output, None, io);
        return Ended::Next;
    };
    let mut connection = Connection::server(config.clone(), Box::new(SystemRng));
    let result = link.handshake(&mut connection);
    let log = setup.msg.as_deref();
    msg::drain(log, io.stdout);
    // The client named the server the second certificate is for: 4.1.1
    // switches its context, whose counters then count the handshake.
    let sent = link.offer().and_then(|offer| offer.server_name);
    let switched = setup
        .second_name
        .as_ref()
        .zip(sent.as_ref())
        .is_some_and(|(name, sent)| sent.eq_ignore_ascii_case(name.as_bytes()));
    if let (Some(name), Output::Full, Some(_)) = (&setup.second_name, output, link.offer()) {
        let hellos = if connection.hello_retried() { 2 } else { 1 };
        for _ in 0..hellos {
            servername_lines(name, sent.as_deref(), switched, link.socket().peer_ip(), io);
        }
    }
    for line in setup.checks.iter().flat_map(|checks| checks.take()) {
        say!(io.stderr, line);
    }
    for line in setup
        .stapler
        .iter()
        .flat_map(|stapler| stapler.take_lines())
    {
        say!(io.stderr, line);
    }
    let verdict = setup.checker.as_ref().map(|checker| checker.take());
    for line in verdict.iter().flat_map(|verdict| &verdict.lines) {
        say!(io.stderr, line);
    }
    // The cache is looked up as the ClientHello is read, whether the
    // handshake goes on or not, and only for a session it offers.
    let offer = link.offer().unwrap_or_default();
    match connection.protocol_version() {
        Some(ProtocolVersion::Tls12) if connection.is_resumed() => counters.hits += 1,
        Some(ProtocolVersion::Tls12) if offer.offers_session => counters.misses += 1,
        // A TLS 1.3 resumption, by ticket or by a session's key, counts a
        // hit.
        Some(ProtocolVersion::Tls13) if connection.is_resumed() => counters.hits += 1,
        _ => {}
    }
    counters.read_cache(config);
    if result.is_err() {
        // A handshake that finished and then found no free ID for a
        // stateful ticket counts as finished, as the oracle's does.
        if connection.error() == Some(oxi_ssl::tls::Error::SessionIdUnavailable)
            && connection.protocol_version() == Some(ProtocolVersion::Tls13)
        {
            counters.finished += 1;
        }
        // Under -early_data the oracle reads 0-RTT data before the rest of
        // the handshake, and so names a failure there: before a TLS 1.3
        // server's first flight or while it still takes 0-RTT data, which
        // more of it than the server takes ends, and anywhere in TLS 1.2,
        // whose handshake that read runs whole.
        let reading_early = request.early_data
            && match connection.protocol_version() {
                Some(ProtocolVersion::Tls13) => {
                    connection.cipher_suite().is_none() || connection.early_data_open()
                }
                _ => true,
            };
        if reading_early {
            say!(io.stderr, "Error reading early data");
            if output == Output::Full {
                say!(io.stdout, "shutting down SSL");
                say!(io.stdout, "CONNECTION CLOSED");
            }
            return Ended::Next;
        }
        let failure = verdict.as_ref().and_then(|verdict| verdict.failure);
        closed_with_error(output, failure, io);
        return Ended::Next;
    }
    if !switched {
        counters.finished += 1;
    }
    if let (Some(mode), Some(root)) = (request.files, &setup.root) {
        let early = early_data(&mut connection);
        let counted: &Counters = counters;
        let stats = |connection: &Connection| {
            let peer = setup.client_certificate(connection);
            status_page(request, connection, &offer, verdict.as_ref(), counted, peer)
        };
        let served = Served {
            mode,
            root,
            binary: request.binmode,
        };
        return serve_file(&served, &mut connection, link, stats, &early, log, io);
    }
    // The echo and the page say when a connection starts and ends.
    let framed = request.rev || request.www;
    let output = request.connection_output();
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
        Output::Full => full_lines(request, &connection, setup, &offer, io),
        Output::Quiet => {}
    }
    let early = early_data(&mut connection);
    if request.www {
        // The 0-RTT data starts the request, which the page answers.
        let peer = setup.client_certificate(&connection);
        let page = status_page(
            request,
            &connection,
            &offer,
            verdict.as_ref(),
            counters,
            peer,
        );
        return www(request, &mut connection, link, &page, &early, log, io);
    }
    let _ = io.stdout.write_all(&early);
    exchange(request, &mut connection, link, log, io)
}

/// What 4.1.1's servername callback prints of a ClientHello, on stdout in
/// the full output, when `-servername` names a second certificate: where
/// it came from and when (UTC, as asctime(3) writes it), that ECH is not
/// set up, the name the client sent and `-servername`'s, and `Switching
/// server context.` when the two match, case aside (`switched`).
fn servername_lines(
    name: &str,
    sent: Option<&[u8]>,
    switched: bool,
    peer: Option<std::net::IpAddr>,
    io: &mut Io<'_>,
) {
    const CALLBACK: &str = "ssl_ech_servername_cb: ";
    let from = peer.map_or_else(String::new, |ip| ip.to_string());
    say!(
        io.stdout,
        format!(
            "{CALLBACK}connection from {from} at {}",
            asctime(crate::verification::now())
        )
    );
    say!(io.stdout, CALLBACK, "ECH not configured");
    if let Some(sent) = sent {
        say!(
            io.stdout,
            CALLBACK,
            "Hostname in TLS extension: \"",
            sent,
            "\""
        );
        say!(io.stdout, CALLBACK, "ctx servername: ", name);
    }
    say!(
        io.stdout,
        CALLBACK,
        "Not switching context - no ECH SUCCESS"
    );
    if switched {
        say!(io.stdout, "Switching server context.");
    }
}

/// `seconds` after the epoch as asctime(3) writes it, in UTC: `Thu Dec 10
/// 02:46:39 2026`.
fn asctime(seconds: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let Ok(at) = oxi_ssl::x509::date_time_from_unix(seconds) else {
        return String::new();
    };
    let day = usize::try_from(seconds.div_euclid(86_400).rem_euclid(7)).unwrap_or(0);
    let month = usize::from(at.month()).saturating_sub(1);
    format!(
        "{} {} {:>2} {:02}:{:02}:{:02} {}",
        DAYS.get(day).copied().unwrap_or("???"),
        MONTHS.get(month).copied().unwrap_or("???"),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.year()
    )
}

/// A handshake that failed: `ERROR` on stderr, the check's failure after
/// it when the client's chain failed one, then the closing lines.
fn closed_with_error(output: Output, failure: Option<Failure>, io: &mut Io<'_>) {
    say!(io.stderr, "ERROR");
    if let Some(failure) = failure {
        say!(io.stderr, "verify error:", failure.text);
    }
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
            hello::listed(&offer.suites, Listed::Suites)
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
            hello::listed(sigalgs, Listed::Sigalgs)
        );
    }
    if let Some(scheme) = connection
        .signature_scheme()
        .or_else(|| rsa_key_exchange_scheme(setup, connection, offer))
    {
        say!(io.stderr, "Own signature type: ", scheme.name());
    }
    match setup.client_certificate(connection) {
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
            match setup.client_failure(connection, verdict) {
                Some(text) => say!(io.stderr, "Verification error: ", text),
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
            hello::listed(groups, Listed::Groups)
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
fn full_lines(
    request: &Request<'_>,
    connection: &Connection,
    setup: &Setup,
    offer: &Offer,
    io: &mut Io<'_>,
) {
    let settings = &setup.settings;
    if let Some(peer) = setup.client_certificate(connection) {
        say!(io.stdout, "Client certificate");
        for line in summary::pem_lines(peer) {
            say!(io.stdout, line);
        }
        let flags = request.names.flags();
        say!(io.stdout, "subject=", summary::name(peer.subject(), flags));
        say!(io.stdout, "issuer=", summary::name(peer.issuer(), flags));
    }
    // A resumption reads no signature algorithms, and in TLS 1.2 no
    // suites or groups either: the oracle prints `Shared ciphers:` alone.
    let resumed = connection.is_resumed();
    let tls12 = connection.protocol_version() == Some(ProtocolVersion::Tls12);
    let shared: Vec<u16> = offer.suites.clone();
    if resumed && tls12 {
        say!(io.stdout, "Shared ciphers:");
    } else if !shared.is_empty() {
        say!(
            io.stdout,
            "Shared ciphers:",
            hello::names(&shared, hello::suite_name)
        );
    }
    if let Some(sigalgs) = offer.sigalgs.as_ref().filter(|_| !resumed) {
        say!(
            io.stdout,
            "Signature Algorithms: ",
            hello::listed(sigalgs, Listed::Sigalgs)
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
    // The scheme of the client's CertificateVerify, as the client prints
    // the server's.
    if let Some(scheme) = connection.peer_signature_scheme() {
        if scheme.digest().is_some() {
            say!(
                io.stdout,
                "Peer signing digest: ",
                names::digest_name(scheme)
            );
        }
        say!(io.stdout, "Peer signature type: ", scheme.name());
    }
    if connection.protocol_version() == Some(ProtocolVersion::Tls12)
        && !connection.is_resumed()
        && let Some(formats) = &offer.point_formats
    {
        let list: Vec<&str> = formats
            .iter()
            .map(|&f| hello::point_format_name(f))
            .collect();
        say!(
            io.stdout,
            "Supported Elliptic Curve Point Formats: ",
            list.join(":")
        );
    }
    if let Some(groups) = offer.groups.as_ref().filter(|_| !(resumed && tls12)) {
        say!(
            io.stdout,
            "Supported groups: ",
            hello::listed(groups, Listed::Groups)
        );
        let ours: Vec<u16> = groups
            .iter()
            .copied()
            .filter(|&code| {
                NamedGroup::from_code(code).is_some_and(|group| match &settings.groups {
                    Some(list) => list.tuples.iter().flatten().any(|&ours| ours == group),
                    // The groups oxi-ssl runs, of the FFDHE groups the
                    // default ffdhe2048 and ffdhe3072.
                    None => match group.kind() {
                        GroupKind::Ffdhe(_) => {
                            matches!(group, NamedGroup::Ffdhe2048 | NamedGroup::Ffdhe3072)
                        }
                        _ => group.is_supported(),
                    },
                })
            })
            .collect();
        say!(
            io.stdout,
            "Shared groups: ",
            hello::names(&ours, hello::group_name)
        );
    }
    for line in client_authorities(connection, request.names.flags()) {
        say!(io.stdout, line);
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
    if connection.is_resumed() {
        say!(io.stdout, "Reused session-id");
    }
    if connection.protocol_version() == Some(ProtocolVersion::Tls12) {
        say!(io.stdout, "Secure Renegotiation IS supported");
    } else {
        say!(io.stdout, "This TLS version forbids renegotiation.");
    }
    for line in request.tls.keying_material(connection) {
        say!(io.stdout, line);
    }
}

/// The certificate authorities a TLS 1.3 client named in its ClientHello
/// (`s_client -requestCAfile`), as the full output and the `-www` page
/// print them after the client's groups: `---`, a heading and one name to a
/// line; nothing when it named none.
fn client_authorities(
    connection: &Connection,
    flags: oxi_ssl::x509::name::NameFlags,
) -> Vec<Vec<u8>> {
    let names: Vec<oxi_ssl::x509::Name> = connection
        .requested_certificate_authorities()
        .unwrap_or_default()
        .iter()
        .filter_map(|der| oxi_ssl::x509::Name::from_der(der).ok())
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    let heading = [
        b"---".to_vec(),
        b"Acceptable server certificate CA names".to_vec(),
    ];
    heading
        .into_iter()
        .chain(names.iter().map(|name| summary::name(name, flags)))
        .collect()
}

/// Data both ways: the client's to stdout, or reversed lines back with
/// `-rev`, and stdin to the client, with the command letters.
fn exchange(
    request: &Request<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    log: Option<&MsgLog>,
    io: &mut Io<'_>,
) -> Ended {
    let mut lines = Lines::new(LINE);
    let mut stdin_open = !request.rev;
    loop {
        msg::drain(log, io.stdout);
        let mut buffer = vec![0u8; input::CHUNK];
        loop {
            let read = connection.read(&mut buffer);
            if read == 0 {
                break;
            }
            let data = buffer.get(..read).unwrap_or_default();
            if request.rev {
                for &byte in data {
                    if let Some(line) = lines.take(byte) {
                        let body = without_line_end(&line);
                        if body == b"CLOSE" {
                            return finish(request, connection, link, log, io, Ended::Next, false);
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
            return finish(request, connection, link, log, io, Ended::Next, false);
        }
        // A record that has come is read before the next event, as the
        // oracle reads one record at a time.
        if let Some(record) = link.next_record() {
            let result = connection.receive(&record, link::now());
            if link.flush(connection).is_err() || result.is_err() {
                return finish(request, connection, link, log, io, Ended::Next, true);
            }
            continue;
        }
        match link.next(stdin_open) {
            Event::Net(_, bytes) => link.push(&bytes),
            // A read that failed, as on a reset, is no close, which
            // `-ignore_unexpected_eof` forgives in both oracles alone.
            Event::NetEnd(_, read_failed) => {
                let ended = connection.end_of_input().is_err();
                let failed = !connection.peer_closed()
                    && (read_failed || (ended && !request.tls.ignore_unexpected_eof));
                return finish(request, connection, link, log, io, Ended::Next, failed);
            }
            Event::Input(bytes) => match command(&bytes, connection, link, log, io) {
                Command::End(ended) => {
                    return finish(request, connection, link, log, io, ended, false);
                }
                Command::Done => {}
                Command::Data => {
                    let data = if request.crlf { crlf(&bytes) } else { bytes };
                    if connection.send(&data).is_err() || link.flush(connection).is_err() {
                        return finish(request, connection, link, log, io, Ended::Next, true);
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
    log: Option<&MsgLog>,
    io: &mut Io<'_>,
) -> Command {
    let ends_line = bytes
        .get(1)
        .is_none_or(|&byte| byte == b'\n' || byte == b'\r');
    let Some(&letter) = bytes.first().filter(|_| ends_line) else {
        return Command::Data;
    };
    match letter {
        b'q' | b'Q' => Command::End(if letter == b'Q' {
            Ended::Exit
        } else {
            Ended::Next
        }),
        b'k' | b'K' => {
            if connection.update_keys(letter == b'K').is_ok() {
                let _ = link.flush(connection);
                msg::drain(log, io.stdout);
                say!(io.stdout, "KEY UPDATE");
            }
            Command::Done
        }
        b'c' => {
            if connection.request_client_certificate().is_ok() {
                let _ = link.flush(connection);
                msg::drain(log, io.stdout);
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

/// A connection's end: the full output's closing lines around the
/// server's `close_notify`, which it sends here as the oracle does after
/// `shutting down SSL`, with `ERROR` where `DONE` goes when the connection
/// `failed` (a record it refused, or a stream that ended with no
/// `close_notify`, unless `-ignore_unexpected_eof`); `-brief` reports the
/// end of a `-rev` connection on stderr.
fn finish(
    request: &Request<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    log: Option<&MsgLog>,
    io: &mut Io<'_>,
    ended: Ended,
    failed: bool,
) -> Ended {
    let output = request.connection_output();
    msg::drain(log, io.stdout);
    if request.rev && output == Output::Brief {
        say!(io.stderr, "CONNECTION CLOSED");
    }
    if output == Output::Full {
        say!(io.stdout, if failed { "ERROR" } else { "DONE" });
        say!(io.stdout, "shutting down SSL");
    }
    let _ = connection.close();
    let _ = link.flush(connection);
    msg::drain(log, io.stdout);
    if output == Output::Full {
        say!(io.stdout, "CONNECTION CLOSED");
    }
    ended
}

/// The most bytes `-rev` and `-www` take as one line, its newline
/// included: a longer line is read in pieces of this size, each a line of
/// its own, as both oracles read it.
const LINE: usize = 16 * 1024;

/// The client's data as `-rev`, `-www`, `-WWW` and `-HTTP` read it: lines
/// of at most `limit` bytes.
struct Lines {
    line: Vec<u8>,
    limit: usize,
}

impl Lines {
    const fn new(limit: usize) -> Self {
        Self {
            line: Vec::new(),
            limit,
        }
    }

    /// Takes the next byte, and gives back the line it ends.
    fn take(&mut self, byte: u8) -> Option<Vec<u8>> {
        self.line.push(byte);
        (byte == b'\n' || self.line.len() == self.limit).then(|| std::mem::take(&mut self.line))
    }
}

/// A line without the carriage returns and newlines it ends with, as
/// `-rev` reverses it.
fn without_line_end(line: &[u8]) -> &[u8] {
    let end = line
        .iter()
        .rposition(|&byte| byte != b'\n' && byte != b'\r')
        .map_or(0, |at| at + 1);
    line.get(..end).unwrap_or_default()
}

/// `-www`: reads the request a line at a time, the 0-RTT data `early`
/// first, and answers the first line that starts with `GET ` with the
/// status `page`, as both oracles do, whatever the path and whatever
/// follows; a client that closes first gets nothing.
fn www(
    request: &Request<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    page: &[u8],
    early: &[u8],
    log: Option<&MsgLog>,
    io: &mut Io<'_>,
) -> Ended {
    let output = request.output();
    let mut lines = Lines::new(LINE);
    let mut asks = |data: &[u8]| {
        data.iter().any(|&byte| {
            lines
                .take(byte)
                .is_some_and(|line| line.starts_with(b"GET "))
        })
    };
    let mut asked = asks(early);
    let mut buffer = vec![0u8; input::CHUNK];
    while !asked {
        let read = connection.read(&mut buffer);
        if read > 0 {
            asked = asks(buffer.get(..read).unwrap_or_default());
            continue;
        }
        if connection.peer_closed() {
            break;
        }
        if let Some(record) = link.next_record() {
            let result = connection.receive(&record, link::now());
            if link.flush(connection).is_err() || result.is_err() {
                return www_end(output, log, io);
            }
            continue;
        }
        match link.next(false) {
            Event::Net(_, bytes) => link.push(&bytes),
            _ => return www_end(output, log, io),
        }
    }
    if asked {
        let _ = connection.send(page);
    }
    let _ = connection.close();
    let _ = link.flush(connection);
    linger(link);
    www_end(output, log, io)
}

/// What `-WWW` and `-HTTP` serve, and how.
struct Served<'a> {
    mode: files::Mode,
    root: &'a Root,
    /// `-http_server_binmode`.
    binary: bool,
}

/// `-WWW` and `-HTTP`: reads the request a line at a time, the 0-RTT data
/// `early` first, and answers the first line that asks for a file, then
/// closes; a client that closes first gets nothing. Lines are at most
/// [`files::LINE`] bytes, so an endless line costs a line's memory, and a
/// file goes out a chunk at a time.
fn serve_file(
    served: &Served<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    stats: impl Fn(&Connection) -> Vec<u8>,
    early: &[u8],
    log: Option<&MsgLog>,
    io: &mut Io<'_>,
) -> Ended {
    let mut lines = Lines::new(files::LINE);
    let mut asked = None;
    let mut take = |data: &[u8], asked: &mut Option<Vec<u8>>| {
        for &byte in data {
            if asked.is_some() {
                return;
            }
            if let Some(line) = lines.take(byte).filter(|line| files::is_request(line)) {
                *asked = Some(line);
            }
        }
    };
    take(early, &mut asked);
    let mut buffer = vec![0u8; input::CHUNK];
    while asked.is_none() {
        let read = connection.read(&mut buffer);
        if read > 0 {
            take(buffer.get(..read).unwrap_or_default(), &mut asked);
            continue;
        }
        if connection.peer_closed() {
            break;
        }
        if let Some(record) = link.next_record() {
            let result = connection.receive(&record, link::now());
            if link.flush(connection).is_err() || result.is_err() {
                msg::drain(log, io.stdout);
                return Ended::Next;
            }
            continue;
        }
        match link.next(false) {
            Event::Net(_, bytes) => link.push(&bytes),
            _ => {
                msg::drain(log, io.stdout);
                return Ended::Next;
            }
        }
    }
    if let Some(line) = asked {
        match files::answer(served.mode, served.root, &line, served.binary) {
            Answer::Stats => {
                let _ = connection.send(&stats(connection));
            }
            Answer::Refused(text) => {
                let _ = connection.send(&[files::TEXT_HEAD, &text].concat());
            }
            Answer::File {
                head,
                mut file,
                name,
            } => {
                say!(io.stderr, b"FILE:", name);
                let _ = connection.send(head);
                loop {
                    let read = match std::io::Read::read(&mut file, &mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => read,
                    };
                    if connection
                        .send(buffer.get(..read).unwrap_or_default())
                        .is_err()
                        || link.flush(connection).is_err()
                    {
                        break;
                    }
                }
            }
        }
    }
    let _ = connection.close();
    let _ = link.flush(connection);
    linger(link);
    msg::drain(log, io.stdout);
    Ended::Next
}

/// Once an answer and the close have gone out, shuts the sending side and
/// drops what the client still sends, until it closes, [`LINGER`] passes,
/// or [`LINGER_BYTES`] have come: closing with input unread resets the
/// connection, and on Windows the reset discards the answer before the
/// client reads it. The socket's reader stops at [`LINGER`] by itself, as
/// each of its reads waits a tick at most, and then says the connection
/// ended, so no thread shuts the socket to wake it.
fn linger(link: &mut Link<'_>) {
    let _ = link.socket().shutdown(Shutdown::Write);
    link.stop_reading_at(std::time::Instant::now() + LINGER);
    let mut left = LINGER_BYTES;
    while left > 0
        && let Event::Net(_, bytes) = link.next(false)
    {
        left = left.saturating_sub(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    }
}

/// The end of a `-www` connection, which only `-brief` reports.
fn www_end(output: Output, log: Option<&MsgLog>, io: &mut Io<'_>) -> Ended {
    msg::drain(log, io.stdout);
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
        format!(
            "    Session-ID-ctx: {}",
            request.sessions.context.map_or_else(
                || "01000000".to_string(),
                |context| context.iter().map(|byte| format!("{byte:02X}")).collect()
            )
        ),
    ];
    // TLS 1.3's secret line, empty as the oracle's is before a ticket.
    if version == ProtocolVersion::Tls13 {
        lines.push("    Resumption PSK: ".to_string());
    }
    lines.extend([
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
    ]);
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

/// How the `-www` page shows an option's value. The oracle's page shows
/// every value as given to any client that completes a handshake.
#[derive(Clone, Copy)]
enum Masked {
    /// As `****`: a passphrase source, a pre-shared key, its identity.
    Whole,
    /// With the URL's user information as `****`.
    Userinfo,
}

/// The options whose values the `-www` page hides, and how.
const MASKED: [(&str, Masked); 6] = [
    ("pass", Masked::Whole),
    ("dpass", Masked::Whole),
    ("psk", Masked::Whole),
    ("psk_identity", Masked::Whole),
    ("proxy", Masked::Userinfo),
    ("status_url", Masked::Userinfo),
];

/// The command line as the `-www` page shows it, with the values of the
/// [`MASKED`] options hidden, given apart (`-pass VALUE`) or joined
/// (`-pass=VALUE`). It walks the arguments with the parser that read
/// them, so a value is hidden exactly where the command took it for one
/// of those options.
fn shown_command_line(args: &[Vec<u8>]) -> String {
    let mut shown: Vec<String> = args
        .iter()
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    let mut at = 0;
    for token in SPEC.parser(args) {
        let Ok(Token::Opt(opt, value)) = token else {
            break;
        };
        let joined = args.get(at).is_some_and(|arg| arg.contains(&b'='));
        let value_at = if value.is_some() && !joined {
            at + 1
        } else {
            at
        };
        let mask = MASKED
            .iter()
            .find_map(|&(name, mask)| (name == opt.name).then_some(mask));
        if let (Some(value), Some(mask), Some(slot)) = (value, mask, shown.get_mut(value_at)) {
            let hidden = match mask {
                Masked::Whole => "****".to_string(),
                Masked::Userinfo => crate::http::hide_userinfo(&String::from_utf8_lossy(value)),
            };
            let head = match args.get(at) {
                Some(arg) if joined => arg
                    .get(..arg.len().saturating_sub(value.len()))
                    .unwrap_or_default(),
                _ => b"",
            };
            *slot = format!("{}{hidden}", String::from_utf8_lossy(head));
        }
        at = value_at + 1;
    }
    std::iter::once("s_server".to_string())
        .chain(shown)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The `-www` page: the command line, the connection, and the counters,
/// as far as the library shows them.
fn status_page(
    request: &Request<'_>,
    connection: &Connection,
    offer: &Offer,
    verdict: Option<&Verdict>,
    counters: &Counters,
    peer: Option<&Certificate>,
) -> Vec<u8> {
    let mut page = String::from(
        "HTTP/1.0 200 ok\r\nContent-type: text/html\r\n\r\n<HTML><BODY BGCOLOR=\"#ffffff\">\n<pre>\n\n",
    );
    page.push_str(&shown_command_line(request.args));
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
    for line in client_authorities(connection, request.names.flags()) {
        page.push_str(&String::from_utf8_lossy(&line));
        page.push('\n');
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
    match peer {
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
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::{Duration, Instant};

    use oxi_ssl::rand::SystemRng;
    use oxi_ssl::tls::{CertificateVerifier, ClientConfig, Connection, UnixTime};
    use oxi_ssl::x509::Certificate;

    use crate::Io;
    use crate::commands::testing::run;
    use crate::net::link;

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

    /// `-CAfile` past 16 MiB, a folder, `/dev/zero` and a FIFO of zeros
    /// name no authority, each read stopping at the bound. The command
    /// stops before that at the trust store, as both oracles stop there for
    /// each (`verify depth is 1`, then their error stack, and no `ACCEPT`),
    /// though they find the root a long file starts with.
    #[test]
    fn long_ca_files_name_no_authorities() {
        use crate::keys::file::flood;

        let root = std::fs::read(fixture("chain/root.pem")).expect("fixture");
        let long = flood::oversized("server-names-long", &root);
        let short = flood::file("server-names-short", &root);
        let folder = short.parent().expect("a folder").to_path_buf();
        let named = |path: &std::path::Path| {
            super::requested_authorities(path.to_str().expect("utf-8").as_bytes()).len()
        };
        assert_eq!(named(&short), 1);
        assert_eq!(named(&long), 0);
        assert_eq!(named(&folder), 0);
        #[cfg(unix)]
        {
            assert_eq!(named(std::path::Path::new("/dev/zero")), 0);
            let (fifo, writer) = flood::fifo("server-names-fifo");
            assert_eq!(named(&fifo), 0);
            flood::assert_stopped(writer);
        }
        let device = cfg!(unix).then(|| "/dev/zero".to_string());
        let refused = [long.name(), folder.to_string_lossy().into_owned()]
            .into_iter()
            .chain(device);
        for ca in refused {
            let (sent, received) = mpsc::channel();
            let given = ca.clone();
            std::thread::spawn(move || {
                let _ = sent.send(run(
                    &["s_server", "-verify", "1", "-CAfile", &given, "-nocert"],
                    b"",
                ));
            });
            let (code, out, err) = received
                .recv_timeout(Duration::from_secs(60))
                .expect("refused before it listens");
            assert_eq!(
                (code, out.as_str(), err.as_str()),
                (1, "", "verify depth is 1\n"),
                "{ca}"
            );
        }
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

    /// How long an in-process client or server may run.
    const DEADLINE: Duration = Duration::from_secs(60);

    /// A command's exit code, stdout and stderr.
    type Ran = (u8, String, String);

    /// Runs `f` on a thread of its own and returns what it gave; the test
    /// fails when `f` panics or runs past the deadline.
    fn within<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (sent, received) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(f());
        });
        match received.recv_timeout(DEADLINE) {
            Ok(value) => value,
            Err(RecvTimeoutError::Timeout) => panic!("{what} did not end within {DEADLINE:?}"),
            Err(RecvTimeoutError::Disconnected) => panic!("{what} panicked"),
        }
    }

    /// Runs `args` in process, as `run` does, with owned arguments.
    fn dispatch(args: &[String], stdin: &[u8]) -> Ran {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&args, stdin)
    }

    /// A stdin that gives one piece per read, as a terminal gives a line,
    /// so that each piece is a chunk the server reads for a command.
    struct Pieces(VecDeque<Vec<u8>>);

    impl Read for Pieces {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(piece) = self.0.pop_front() else {
                return Ok(0);
            };
            let len = piece.len().min(buf.len());
            buf.get_mut(..len)
                .unwrap_or_default()
                .copy_from_slice(piece.get(..len).unwrap_or_default());
            if let Some(rest) = piece.get(len..).filter(|rest| !rest.is_empty()) {
                self.0.push_front(rest.to_vec());
            }
            Ok(len)
        }
    }

    /// An `s_server` run in process on a loopback port the test bound, so
    /// no other test or program can take it first.
    struct Server {
        port: u16,
        ended: mpsc::Receiver<Ran>,
    }

    impl Server {
        /// Starts `s_server` with `args` for `connections` connections,
        /// its stdin the `stdin` pieces.
        fn start(args: &[String], connections: usize, stdin: &[&[u8]]) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
            let port = listener.local_addr().expect("address").port();
            let mut all: Vec<Vec<u8>> = [
                "-accept".to_string(),
                format!("127.0.0.1:{port}"),
                "-naccept".to_string(),
                connections.to_string(),
            ]
            .into_iter()
            .map(String::into_bytes)
            .collect();
            all.extend(args.iter().map(|arg| arg.as_bytes().to_vec()));
            let mut stdin = Pieces(stdin.iter().map(|piece| piece.to_vec()).collect());
            let (sent, ended) = mpsc::channel();
            std::thread::spawn(move || {
                let (mut out, mut err) = (Vec::new(), Vec::new());
                let code = super::serve_on(
                    listener,
                    &all,
                    &mut Io {
                        stdin: crate::Stdin::new(&mut stdin),
                        stdout: &mut out,
                        stderr: &mut err,
                    },
                );
                let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
                let _ = sent.send((code, text(&out), text(&err)));
            });
            Self { port, ended }
        }

        /// What the server printed once it ended. A client that never
        /// connected, such as one whose session file is missing, leaves it
        /// waiting: bare connections, which fail their handshakes, end its
        /// count.
        fn finish(self) -> Ran {
            let start = Instant::now();
            loop {
                match self.ended.recv_timeout(Duration::from_millis(200)) {
                    Ok(ran) => return ran,
                    Err(RecvTimeoutError::Timeout) if start.elapsed() < DEADLINE => {
                        drop(TcpStream::connect(("127.0.0.1", self.port)));
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        panic!("the server did not end within {DEADLINE:?} of its clients")
                    }
                    Err(RecvTimeoutError::Disconnected) => panic!("the server panicked"),
                }
            }
        }
    }

    /// Runs `s_client` in process against `host:port` with `args`, fed
    /// `stdin`, under the deadline.
    fn client_at(host: &str, port: u16, args: &[String], stdin: &[u8]) -> Ran {
        let mut all = vec![
            "s_client".to_string(),
            "-connect".into(),
            format!("{host}:{port}"),
        ];
        all.extend_from_slice(args);
        let stdin = stdin.to_vec();
        within("the client", move || dispatch(&all, &stdin))
    }

    /// What one `s_client` and `s_server` session in process printed.
    struct Session {
        client_code: u8,
        client_out: String,
        client_err: String,
        server_out: String,
        server_err: String,
    }

    /// Every stream, for an assertion's message.
    impl std::fmt::Display for Session {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "client exit {}\n-- client stdout\n{}\n-- client stderr\n{}\n-- server stdout\n{}\n-- server stderr\n{}",
                self.client_code,
                self.client_out,
                self.client_err,
                self.server_out,
                self.server_err
            )
        }
    }

    /// What one server and each of its clients printed.
    struct Sessions {
        clients: Vec<Ran>,
        server_out: String,
        server_err: String,
    }

    /// Every stream, for an assertion's message.
    impl std::fmt::Display for Sessions {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            for (index, (code, out, err)) in self.clients.iter().enumerate() {
                writeln!(
                    f,
                    "client {index} exit {code}\n-- stdout\n{out}\n-- stderr\n{err}"
                )?;
            }
            write!(
                f,
                "-- server stdout\n{}\n-- server stderr\n{}",
                self.server_out, self.server_err
            )
        }
    }

    /// Runs `s_server` with `server` for one connection and `s_client`
    /// with `client` against it, in this process, the client fed `stdin`.
    fn session(server: &[String], client: &[String], stdin: &[u8]) -> Session {
        session_at(server, "127.0.0.1", client, stdin)
    }

    /// As [`session`], with the client connecting to `host`, which names
    /// the server's loopback address.
    fn session_to(server: &[String], host: &str, client: &[String]) -> Session {
        session_at(server, host, client, b"")
    }

    fn session_at(server: &[String], host: &str, client: &[String], stdin: &[u8]) -> Session {
        let mut ran = sessions_at(server, host, &[(client.to_vec(), stdin.to_vec())]);
        let (client_code, client_out, client_err) = ran.clients.pop().unwrap_or_default();
        Session {
            client_code,
            client_out,
            client_err,
            server_out: ran.server_out,
            server_err: ran.server_err,
        }
    }

    /// One server for each of `clients` in turn, each with its stdin.
    fn sessions_at(server: &[String], host: &str, clients: &[(Vec<String>, Vec<u8>)]) -> Sessions {
        let running = Server::start(server, clients.len(), &[]);
        let clients = clients
            .iter()
            .map(|(args, stdin)| client_at(host, running.port, args, stdin))
            .collect();
        let (_, server_out, server_err) = running.finish();
        Sessions {
            clients,
            server_out,
            server_err,
        }
    }

    /// Takes any certificate: the client of [`request`] talks to a server
    /// the test started.
    struct AnyCertificate;

    impl CertificateVerifier for AnyCertificate {
        fn verify(
            &self,
            _end_entity: &Certificate,
            _intermediates: &[Certificate],
            _ocsp_responses: &[Option<Vec<u8>>],
            _server_name: Option<&str>,
            _now: UnixTime,
        ) -> Result<(), oxi_ssl::tls::Error> {
            Ok(())
        }
    }

    /// Sends `request` to the server at `port` through the TLS library's
    /// own client, then ends the socket's sending side, and returns what
    /// the server sent until it closed.
    fn request(port: u16, request: &[u8]) -> Vec<u8> {
        request_keeping(port, request, true).0
    }

    /// [`request`], ending the sending side only with `close`, and the
    /// socket, or the error that ended the reading.
    fn request_keeping(
        port: u16,
        request: &[u8],
        close: bool,
    ) -> (Vec<u8>, std::io::Result<TcpStream>) {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).expect("connects");
        socket.set_read_timeout(Some(DEADLINE)).expect("timeout");
        socket.set_write_timeout(Some(DEADLINE)).expect("timeout");
        let config = ClientConfig::builder(Arc::new(AnyCertificate))
            .build()
            .expect("config");
        let mut tls =
            Connection::client(Arc::new(config), Box::new(SystemRng), link::now()).expect("client");
        let mut buffer = vec![0u8; 1 << 16];
        let mut failed = None;
        let mut read_socket = |socket: &mut TcpStream, buffer: &mut [u8]| match socket.read(buffer)
        {
            Ok(read) => read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                panic!("the server sent nothing within {DEADLINE:?}")
            }
            Err(error) => {
                failed = Some(error);
                0
            }
        };
        socket.write_all(&tls.take_output()).expect("sends");
        while tls.is_handshaking() {
            let read = read_socket(&mut socket, &mut buffer);
            assert!(read > 0, "the server closed in the handshake");
            tls.receive(buffer.get(..read).unwrap_or_default(), link::now())
                .expect("handshakes");
            socket.write_all(&tls.take_output()).expect("sends");
        }
        tls.send(request).expect("sends");
        socket.write_all(&tls.take_output()).expect("sends");
        if close {
            socket.shutdown(Shutdown::Write).expect("ends");
        }
        let mut received = Vec::new();
        let mut plain = vec![0u8; 1 << 16];
        loop {
            let read = read_socket(&mut socket, &mut buffer);
            if read == 0
                || tls
                    .receive(buffer.get(..read).unwrap_or_default(), link::now())
                    .is_err()
            {
                break;
            }
            loop {
                let got = tls.read(&mut plain);
                if got == 0 {
                    break;
                }
                received.extend_from_slice(plain.get(..got).unwrap_or_default());
            }
            if tls.peer_closed() {
                break;
            }
        }
        (received, failed.map_or(Ok(socket), Err))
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

    /// The lines of `text` without `-msg`'s dumps.
    fn without_dumps(text: &str) -> Vec<&str> {
        text.lines()
            .filter(|line| {
                !(line.len() > 4
                    && line.starts_with("    ")
                    && line[4..]
                        .split(' ')
                        .all(|byte| byte.len() == 2 && byte.bytes().all(|b| b.is_ascii_hexdigit())))
            })
            .collect()
    }

    #[test]
    fn msg_lines_come_where_the_oracle_prints_them() {
        // Full output on both sides, as 4.1.1 prints it: the client's
        // handshake lines between CONNECTED and the summary, its data's
        // after; the server's lines of each record before its data, and its
        // close_notify between `shutting down SSL` and `CONNECTION CLOSED`.
        let mut full_client = strings(&["-msg", "-verify_return_error", "-CAfile"]);
        full_client.push(fixture(&format!("self/{EC}.pem")));
        let ran = session(
            &server(EC, &["-msg", "-tls1_3", "-num_tickets", "0"]),
            &full_client,
            b"ping\n",
        );
        assert_eq!(ran.client_code, 0, "{ran}");
        let client = without_dumps(&ran.client_out);
        assert!(client[0].starts_with("CONNECTED("), "{ran}");
        assert_eq!(
            client[1], ">>> TLS 1.0, RecordHeader [length 0005]",
            "{ran}"
        );
        assert!(
            client[2].starts_with(">>> TLS 1.3, Handshake [length ")
                && client[2].ends_with("], ClientHello"),
            "{ran}"
        );
        let summary = client
            .iter()
            .position(|line| *line == "---")
            .expect("summary");
        assert!(
            client[summary - 1].starts_with(">>> TLS 1.3, Handshake [length 0024], Finished"),
            "{ran}"
        );
        assert!(
            client[..summary]
                .iter()
                .skip(1)
                .all(|line| line.starts_with(">>> ") || line.starts_with("<<< ")),
            "{ran}"
        );
        let data = client
            .iter()
            .rposition(|line| *line == "---")
            .expect("the summary's end");
        assert_eq!(
            client[data + 1..data + 3],
            [
                ">>> TLS 1.2, RecordHeader [length 0005]",
                ">>> TLS 1.2, InnerContent [length 0001]"
            ],
            "{ran}"
        );
        let server = without_dumps(&ran.server_out);
        let hello = server
            .iter()
            .position(|line| line.ends_with("], ServerHello"))
            .expect("the ServerHello's line");
        let summary = server
            .iter()
            .position(|line| line.starts_with("CIPHER is "))
            .expect("the summary");
        assert!(hello < summary, "{ran}");
        let ping = server
            .iter()
            .position(|line| *line == "ping")
            .expect("ping");
        let closed = server
            .iter()
            .position(|line| *line == "CONNECTION CLOSED")
            .expect("closed");
        assert_eq!(
            server[ping - 2..=closed],
            [
                "<<< TLS 1.2, RecordHeader [length 0005]",
                "<<< TLS 1.3, InnerContent [length 0001]",
                "ping",
                "<<< TLS 1.2, RecordHeader [length 0005]",
                "<<< TLS 1.3, InnerContent [length 0001]",
                "<<< TLS 1.3, Alert [length 0002], warning close_notify",
                "DONE",
                "shutting down SSL",
                ">>> TLS 1.2, RecordHeader [length 0005]",
                ">>> TLS 1.2, InnerContent [length 0001]",
                ">>> TLS 1.3, Alert [length 0002], warning close_notify",
                "CONNECTION CLOSED",
            ],
            "{ran}"
        );
    }

    #[test]
    fn a_record_s_lines_come_before_its_data() {
        let running = Server::start(&server(EC, &["-brief"]), 1, &[b"abc\n", b"q\n"]);
        let (code, out, _) = client_at(
            "127.0.0.1",
            running.port,
            &client(EC, &["-ign_eof", "-msg"]),
            b"",
        );
        let _ = running.finish();
        assert_eq!(code, 0, "{out}");
        let lines = without_dumps(&out);
        let data = lines.iter().position(|line| *line == "abc").expect("abc");
        assert_eq!(
            lines[data - 2..data],
            [
                "<<< TLS 1.2, RecordHeader [length 0005]",
                "<<< TLS 1.3, InnerContent [length 0001]"
            ],
            "{out}"
        );
    }

    #[test]
    fn msgfile_takes_the_lines_off_stdout() {
        let dir = scratch("msgfile");
        let (client_file, server_file) = (dir.join("client.txt"), dir.join("server.txt"));
        let path = |file: &std::path::Path| file.to_str().unwrap_or_default().to_string();
        let mut server_args = server(EC, &["-brief", "-msg", "-msgfile"]);
        server_args.push(path(&server_file));
        let mut client_args = client(EC, &["-msg", "-msgfile"]);
        client_args.push(path(&client_file));
        let ran = session(&server_args, &client_args, b"ping\n");
        assert_eq!(ran.client_code, 0, "{ran}");
        assert_eq!(ran.server_out, "ping\n", "{ran}");
        assert_eq!(ran.client_out, "", "{ran}");
        let client = std::fs::read_to_string(&client_file).expect("client lines");
        let server = std::fs::read_to_string(&server_file).expect("server lines");
        assert!(client.starts_with(">>> TLS 1.0, RecordHeader [length 0005]\n    16 03 01 "));
        assert!(server.starts_with("<<< TLS 1.0, RecordHeader [length 0005]\n    16 03 01 "));
        assert!(
            server.ends_with("warning close_notify\n    01 00\n"),
            "{server}"
        );
    }

    #[test]
    fn a_brief_session_in_process() {
        let ran = session(&server(EC, &["-brief"]), &client(EC, &[]), b"ping\n");
        assert_eq!(ran.client_code, 0, "{ran}");
        assert_eq!(line(&ran.client_err, "Verification"), Some("OK"), "{ran}");
        assert_eq!(
            line(&ran.client_err, "Protocol version"),
            Some("TLSv1.3"),
            "{ran}"
        );
        assert_eq!(
            line(&ran.server_err, "Own signature type"),
            Some("ecdsa_secp256r1_sha256"),
            "{ran}"
        );
        assert_eq!(ran.server_out, "ping\n", "{ran}");
        assert!(ran.client_err.ends_with("DONE\n"), "{ran}");
    }

    #[test]
    fn versions_suites_groups_and_sigalgs_reach_the_handshake() {
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-SHA"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Protocol version"),
            Some("TLSv1.2"),
            "{ran}"
        );
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("ECDHE-ECDSA-AES128-SHA"),
            "{ran}"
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
            Some("TLS_CHACHA20_POLY1305_SHA256"),
            "{ran}"
        );
        assert_eq!(
            line(&ran.client_err, "Negotiated TLS1.3 group"),
            Some("SecP384r1MLKEM1024"),
            "{ran}"
        );
        let ran = session(
            &server(EC, &["-brief", "-groups", "x448"]),
            &client(EC, &["-curves", "x25519:x448", "-no_tls1_2"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Peer Temp Key"),
            Some("X448, 448 bits"),
            "{ran}"
        );
        let ran = session(
            &server("rsa_pss_rsae", &["-brief"]),
            &client("rsa_pss_rsae", &["-sigalgs", "rsa_pss_rsae_sha384"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Signature type"),
            Some("rsa_pss_rsae_sha384"),
            "{ran}"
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
            Some("rsa_pss_rsae_sha512"),
            "{ran}"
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
            Some("ECDHE-ECDSA-AES256-SHA"),
            "{ran}"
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
            Some("TLS_AES_128_GCM_SHA256"),
            "{ran}"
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
            "{ran}"
        );
        let mut sni = server(EC, &["-brief", "-servername", "localhost", "-cert2"]);
        sni.extend([
            fixture("self/ed25519.pem"),
            "-key2".into(),
            fixture("self/ed25519.key"),
        ]);
        let ran = session(&sni, &strings(&["-brief", "-servername", "localhost"]), b"");
        assert_eq!(
            line(&ran.client_err, "Signature type"),
            Some("ed25519"),
            "{ran}"
        );
        let ran = session(&sni, &strings(&["-brief"]), b"");
        assert_eq!(
            line(&ran.client_err, "Signature type"),
            Some("ecdsa_secp256r1_sha256"),
            "{ran}"
        );
        assert!(
            ran.client_err.starts_with("Can't use SSL_get_servername\n"),
            "{ran}"
        );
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
        assert_eq!(ran.client_code, 0, "{ran}");
        // OpenSSL's PSK list puts DHE_PSK before ECDHE_PSK, and the server
        // takes ChaCha20-Poly1305 first.
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("DHE-PSK-CHACHA20-POLY1305"),
            "{ran}"
        );
        let ran = session(
            &psk_server,
            &strings(&["-brief", "-tls1_2", "-psk", psk, "-cipher", "PSK"]),
            b"",
        );
        assert_eq!(ran.client_code, 1, "{ran}");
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
            Some("CN=localhost"),
            "{ran}"
        );
        assert_eq!(line(&ran.server_err, "Verification"), Some("OK"), "{ran}");
        assert_eq!(
            line(&ran.client_err, "Own signature type"),
            Some("ed25519"),
            "{ran}"
        );
        let ran = session(
            &server(EC, &["-brief", "-Verify", "1"]),
            &client(EC, &[]),
            b"",
        );
        assert!(ran.server_err.contains("ERROR\n"), "{ran}");
        let ran = session(
            &server(EC, &["-brief"]),
            &strings(&["-brief", "-verify_return_error"]),
            b"",
        );
        assert_eq!(ran.client_code, 1, "{ran}");
        assert!(
            ran.client_err
                .contains("verify error:num=18:self-signed certificate\n"),
            "{ran}"
        );
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-verify_hostname", "localhost"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Verified peername"),
            Some("localhost"),
            "{ran}"
        );
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-verify_hostname", "other.example"]),
            b"",
        );
        assert_eq!(ran.client_code, 1, "{ran}");
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-purpose", "smimesign"]),
            b"",
        );
        assert_eq!(ran.client_code, 1, "{ran}");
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
            .unwrap_or_else(|| panic!("no byte count:\n{ran}"))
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

    /// The bytes `s_client`'s full summary says the handshake read.
    fn read_count(ran: &Session) -> usize {
        ran.client_out
            .lines()
            .find_map(|line| {
                line.strip_prefix("SSL handshake has read ")?
                    .split(' ')
                    .next()?
                    .parse::<usize>()
                    .ok()
            })
            .unwrap_or_else(|| panic!("no byte count:\n{ran}"))
    }

    #[test]
    fn server_switches_reach_the_handshake() {
        let ran = session(&server(EC, &["-no_ems"]), &strings(&["-tls1_2"]), b"");
        assert!(
            ran.client_out
                .contains("\n    Extended master secret: no\n"),
            "{ran}"
        );
        let read = |server_args: &[&str]| read_count(&session(&server(EC, server_args), &[], b""));
        assert!(read(&["-stateless"]) > read(&[]));
        let cbc = |server_args: &[&str]| {
            read_count(&session(
                &server(EC, server_args),
                &strings(&["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-SHA"]),
                b"",
            ))
        };
        assert!(cbc(&["-no_etm"]) < cbc(&[]));
        let ran = session(
            &server(EC, &["-brief"]),
            &client(EC, &["-ciphersuites", "TLS_AES_128_GCM_SHA256"]),
            b"",
        );
        assert_eq!(
            line(&ran.client_err, "Ciphersuite"),
            Some("TLS_AES_128_GCM_SHA256"),
            "{ran}"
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
        assert_eq!(
            line(&by_name.client_err, "Signature type"),
            Some("ed25519"),
            "{by_name}"
        );
        let without = session_to(&sni, "localhost", &strings(&["-brief", "-noservername"]));
        assert_eq!(
            line(&without.client_err, "Signature type"),
            Some("ecdsa_secp256r1_sha256"),
            "{without}"
        );
    }

    #[test]
    fn ffdhe_groups_reach_the_dhe_suites() {
        let dhe = ["-brief", "-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256"];
        let ran = session(&server("rsa_pss_rsae", &dhe), &strings(&dhe), b"");
        assert_eq!(
            line(&ran.client_err, "Peer Temp Key"),
            Some("DH, 2048 bits"),
            "{ran}"
        );
        let mut client_args = strings(&dhe);
        client_args.extend(strings(&["-groups", "ffdhe3072"]));
        let ran = session(&server("rsa_pss_rsae", &dhe), &client_args, b"");
        assert_eq!(
            line(&ran.client_err, "Peer Temp Key"),
            Some("DH, 3072 bits"),
            "{ran}"
        );
        let mut server_args = dhe.to_vec();
        server_args.extend(["-groups", "ffdhe3072"]);
        let ran = session(&server("rsa_pss_rsae", &server_args), &strings(&dhe), b"");
        assert_eq!(
            line(&ran.client_err, "Peer Temp Key"),
            Some("DH, 3072 bits"),
            "{ran}"
        );
    }

    /// A scratch folder for one test.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-{name}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    /// The permission bits of a file, on systems that have them.
    #[cfg(unix)]
    fn mode(path: &std::path::Path) -> Option<u32> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .ok()
            .map(|meta| meta.permissions().mode() & 0o777)
    }

    #[test]
    fn key_logs_of_both_sides_match() {
        let dir = scratch("keylog");
        let client_log = dir.join("client.log");
        let server_log = dir.join("server.log");
        let _ = std::fs::remove_file(&client_log);
        let _ = std::fs::remove_file(&server_log);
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
        assert_eq!(ran.client_code, 0, "{ran}");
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
        // Each new key log is its owner's alone: it holds every secret.
        #[cfg(unix)]
        assert_eq!(
            (mode(&client_log), mode(&server_log)),
            (Some(0o600), Some(0o600))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rev_reverses_lines_of_16_kib_at_most() {
        // A line of 16 KiB and two bytes is answered as two lines; the
        // carriage returns and newlines that end a line are dropped, and
        // `CLOSE` ends the connection whatever ends its line.
        let mut stdin = b"abc\r\r\n".to_vec();
        stdin.extend([b'a'; LINE_FOR_TESTS]);
        stdin.extend(b"bc\nCLOSE\r\n");
        let ran = session(
            &server(EC, &["-brief", "-rev"]),
            &client(EC, &["-ign_eof"]),
            &stdin,
        );
        let mut expected = b"cba\n".to_vec();
        expected.extend([b'a'; LINE_FOR_TESTS]);
        expected.extend(b"\ncb\n");
        assert!(
            ran.client_out.as_bytes() == expected.as_slice(),
            "{} bytes back\n{}",
            ran.client_out.len(),
            ran.client_err
        );
        assert!(
            ran.server_err.starts_with("CONNECTION ESTABLISHED\n"),
            "{ran}"
        );
        assert!(ran.server_err.ends_with("CONNECTION CLOSED\n"), "{ran}");
    }

    /// The longest line both oracles' `-rev` and `-www` read, spelled
    /// apart from `LINE` so that a change to that fails these tests.
    const LINE_FOR_TESTS: usize = 16 * 1024;

    #[test]
    fn www_answers_the_first_get_line() {
        // The page goes out as the line arrives: no blank line is waited
        // for, the lines before it are read and passed over, and a line of
        // 16 KiB is one line, so a `GET ` after it starts a line.
        let mut long = vec![b'a'; LINE_FOR_TESTS];
        long.extend(b"GET / HTTP/1.0\r\n");
        for stdin in [
            b"GET / HTTP/1.0\r\n".to_vec(),
            b"POST / HTTP/1.0\r\n\r\nGET /x HTTP/1.0\r\n".to_vec(),
            long,
        ] {
            let ran = session(
                &server(EC, &["-www", "-brief"]),
                &client(EC, &["-quiet", "-ign_eof"]),
                &stdin,
            );
            assert!(ran.client_out.starts_with("HTTP/1.0 200 ok\r\n"), "{ran}");
            assert!(
                ran.server_err.starts_with("CONNECTION ESTABLISHED\n"),
                "{ran}"
            );
        }
    }

    #[test]
    fn www_answers_nothing_but_get() {
        let mut straddling = vec![b'a'; LINE_FOR_TESTS - 1];
        straddling.extend(b"GET / HTTP/1.0\r\n");
        let mut after_a_line = vec![b'a'; LINE_FOR_TESTS];
        after_a_line.extend(b"GET / HTTP/1.0\r\n");
        let requests: [&[u8]; 4] = [
            b"POST / HTTP/1.0\r\n\r\n",
            b"get / HTTP/1.0\r\n\r\n",
            &straddling,
            &after_a_line,
        ];
        let running = Server::start(&server(EC, &["-www", "-quiet"]), requests.len(), &[]);
        let answers: Vec<Vec<u8>> = requests
            .iter()
            .map(|asked| request(running.port, asked))
            .collect();
        let (code, out, err) = running.finish();
        let pages: Vec<bool> = answers
            .iter()
            .map(|answer| answer.starts_with(b"HTTP/1.0 200 ok\r\n"))
            .collect();
        assert_eq!(
            pages,
            [false, false, false, true],
            "exit {code}\n{out}\n{err}"
        );
    }

    /// A client that sends more than the server reads before it answers
    /// gets the page, and the connection ends without a reset: closing
    /// with input unread resets it, and on Windows the reset discards the
    /// page before the client reads it. The server reads on until the
    /// client closes, or for a second when it never does.
    #[test]
    fn www_reads_what_is_left_before_it_closes() {
        let mut asked = b"GET / HTTP/1.0\r\n".to_vec();
        while asked.len() < 1 << 20 {
            asked.extend(b"X-Padding: ");
            asked.extend([b'a'; 1000]);
            asked.extend(b"\r\n");
        }
        for (mode, close) in [("-www", true), ("-WWW", true), ("-www", false)] {
            let running = Server::start(&server(EC, &[mode, "-quiet"]), 1, &[]);
            let (answer, socket) = request_keeping(running.port, &asked, close);
            let ran = running.finish();
            assert!(
                answer.starts_with(b"HTTP/1.0 200 ok\r\n"),
                "{mode}: {ran:?}"
            );
            let socket = socket.unwrap_or_else(|error| panic!("{mode}: {error}"));
            assert!(
                socket.take_error().expect("error").is_none(),
                "{mode}: the connection was reset"
            );
        }
    }

    #[test]
    fn the_page_shows_no_secret() {
        let ran = session(
            &server(
                EC,
                &[
                    "-www",
                    "-pass",
                    "pass:Wr0ngHorse",
                    "--psk=c0ffee42c0ffee42",
                    "-psk_identity",
                    "id-zq9",
                    "-psk_hint",
                    "hint",
                    "-dpass",
                    "pass:Hunter2Secret",
                    "-proxy=http://alice:ProxySecret@127.0.0.1:3128",
                    "-status_url",
                    "http://u:StatusPw@127.0.0.1:1/ocsp",
                ],
            ),
            &client(EC, &["-quiet", "-ign_eof"]),
            b"GET / HTTP/1.0\r\n",
        );
        assert!(
            ran.client_out.contains(
                " -www -pass **** --psk=**** -psk_identity **** -psk_hint hint -dpass **** \
                 -proxy=http://****@127.0.0.1:3128 -status_url http://****@127.0.0.1:1/ocsp \n"
            ),
            "{ran}"
        );
        for secret in [
            "Wr0ngHorse",
            "c0ffee42",
            "id-zq9",
            "Hunter2Secret",
            "alice",
            "ProxySecret",
            "StatusPw",
        ] {
            assert!(!ran.client_out.contains(secret), "{ran}");
        }
        // The session the page and the full output print.
        assert!(
            ran.client_out.contains("\n    Timeout   : 7200 (sec)\n"),
            "{ran}"
        );
        assert!(
            ran.server_out.contains("\n    Timeout   : 7200 (sec)\n"),
            "{ran}"
        );
    }

    #[test]
    fn the_page_hides_each_value_the_command_took_for_a_secret() {
        let args: Vec<Vec<u8>> = [
            "-psk_hint",
            "-pass",
            "-dpass",
            "pass:Secret",
            "-proxy",
            "u:p/w@h:1",
            "--status_url=https://a:b@d/e",
            "-naccept",
            "1",
        ]
        .iter()
        .map(|arg| arg.as_bytes().to_vec())
        .collect();
        // `-pass` is the hint here, and `-dpass` takes the value after it.
        assert_eq!(
            super::shown_command_line(&args),
            "s_server -psk_hint -pass -dpass **** -proxy ****@h:1 \
             --status_url=https://****@d/e -naccept 1"
        );
    }

    #[test]
    fn the_full_output_names_the_connection() {
        let ran = session(
            &server(EC, &["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
            &client(EC, &[]),
            b"ping\n",
        );
        assert!(
            ran.server_out.contains(
                "\nCIPHER is TLS_AES_256_GCM_SHA384\nThis TLS version forbids renegotiation.\nping\nDONE\nshutting down SSL\nCONNECTION CLOSED\n"
            ),
            "{ran}"
        );
        let ran = session(
            &server(EC, &["-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]),
            &client(EC, &[]),
            b"ping\n",
        );
        assert!(
            ran.server_out.contains(
                "\nCIPHER is ECDHE-ECDSA-AES256-GCM-SHA384\nSecure Renegotiation IS supported\n"
            ) && ran
                .server_out
                .contains("\nSupported Elliptic Curve Point Formats: uncompressed\n"),
            "{ran}"
        );
        assert!(
            ran.server_out
                .ends_with("   1 server accepts that finished\n   0 session cache hits\n   1 session cache misses\n   0 session cache timeouts\n   0 callback cache hits\n   0 cache full overflows (128 allowed)\n"),
            "{ran}"
        );
    }

    /// The server's stdin, a line per read, reaches the client, with
    /// `-crlf`'s carriage returns, until a command line ends it.
    fn server_stdin(extra: &[&str], stdin: &[&[u8]]) -> Session {
        let running = Server::start(&server(EC, extra), 1, stdin);
        let (client_code, client_out, client_err) =
            client_at("127.0.0.1", running.port, &client(EC, &["-ign_eof"]), b"");
        let (_, server_out, server_err) = running.finish();
        Session {
            client_code,
            client_out,
            client_err,
            server_out,
            server_err,
        }
    }

    #[test]
    fn server_commands_and_crlf() {
        // `q` ends the connection, so the `Q` after it is never read.
        let ran = server_stdin(&["-brief", "-crlf"], &[b"abc\n", b"q\n", b"Q\n"]);
        assert_eq!(
            (ran.client_code, ran.client_out.as_str()),
            (0, "abc\r\n"),
            "{ran}"
        );
        let ran = server_stdin(&["-brief"], &[b"abc\n", b"Q\n"]);
        assert_eq!(
            (ran.client_code, ran.client_out.as_str()),
            (0, "abc\n"),
            "{ran}"
        );
        // `P` writes its line outside TLS, which the client cannot read.
        let ran = server_stdin(&["-brief"], &[b"P\n", b"q\n"]);
        assert_eq!(ran.client_code, 1, "{ran}");
    }

    #[test]
    fn a_taken_port_is_reported() {
        let taken = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = taken.local_addr().expect("address").port();
        let args = strings(&[
            "s_server",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-nocert",
            "-brief",
        ]);
        let (code, out, err) = within("the server", move || dispatch(&args, b""));
        assert_eq!(code, 0, "{out}{err}");
        assert!(err.starts_with("unable to bind socket: "), "{err}");
        drop(taken);
    }

    #[test]
    fn failed_accepts_are_passed_over() {
        let mut results = VecDeque::from([
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted)),
            Err(std::io::Error::other("EPROTO")),
            Ok(7),
        ]);
        let mut calls = 0;
        let got = super::accept(|| {
            calls += 1;
            results.pop_front().unwrap_or(Ok(0))
        });
        assert_eq!((got, calls), (7, 3));
    }

    #[test]
    fn session_files_resume_in_tls12() {
        let dir = scratch("sessions12");
        let file = dir.join("session.pem");
        let _ = std::fs::remove_file(&file);
        let path = file.to_str().unwrap_or_default();
        let ran = sessions_at(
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
        let [(first_code, _, first_err), (code, out, _)] = ran.clients.as_slice() else {
            panic!("two clients:\n{ran}");
        };
        assert_eq!(*first_code, 0, "{ran}");
        // The first handshake was full, the second resumed the saved
        // session, and printed it.
        assert!(first_err.contains("Hash used: SHA256\n"), "{ran}");
        assert_eq!(*code, 0, "{ran}");
        assert!(out.contains("Reused, TLSv1.2, Cipher is "), "{ran}");
        assert!(
            out.contains("\nSSL-Session:\n    Protocol  : TLSv1.2\n"),
            "{ran}"
        );
        assert!(out.contains("\n    Extended master secret: yes\n"), "{ran}");
        assert!(out.contains("\n    Master-Key: "), "{ran}");
        let saved = std::fs::read(&file).unwrap_or_default();
        let text = crate::net::session::Session::from_pem(&saved, 0).map(|session| session.text());
        assert!(
            text.is_some_and(|text| text.starts_with(b"SSL-Session:\n    Protocol  : TLSv1.2\n")),
            "{}",
            String::from_utf8_lossy(&saved)
        );
        // A new session file is its owner's alone: it holds the master
        // secret.
        #[cfg(unix)]
        assert_eq!(mode(&file), Some(0o600));
        let missing = strings(&[
            "s_client",
            "-sess_in",
            dir.join("none.pem").to_str().unwrap_or_default(),
        ]);
        let (code, _, err) = within("the client", move || dispatch(&missing, b""));
        assert_eq!((code, err.ends_with("none.pem\n")), (1, true), "{err}");
        assert!(err.starts_with("Can't open session file "), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn early_data_rides_a_saved_tls13_session() {
        let dir = scratch("early");
        let file = dir.join("session.pem");
        let _ = std::fs::remove_file(&file);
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
        let ran = sessions_at(
            &server(EC, &["-www", "-tls1_3", "-early_data"]),
            "127.0.0.1",
            &[(first, get), (second, b"\r\n\r\n".to_vec())],
        );
        let [(_, first_out, _), (code, out, _)] = ran.clients.as_slice() else {
            panic!("two clients:\n{ran}");
        };
        assert!(
            first_out.contains("---\nPost-Handshake New Session Ticket arrived:\nSSL-Session:\n"),
            "{ran}"
        );
        assert!(
            first_out.contains("    Max Early Data: 16384\n---\nread R BLOCK\n"),
            "{ran}"
        );
        // The page answers the 0-RTT request: the client sent nothing else.
        assert_eq!(*code, 0, "{ran}");
        assert!(out.contains("Reused, TLSv1.3, Cipher is "), "{ran}");
        assert!(out.contains("\nEarly data was accepted\n"), "{ran}");
        assert!(out.contains("HTTP/1.0 200 ok\r\n"), "{ran}");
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
        assert!(requested.starts_with("ecdsa_secp256r1_sha256:"), "{ran}");
        let mut full = strings(&["-CAfile", &fixture(&format!("self/{EC}.pem"))]);
        full.extend(strings(&ed25519));
        full.extend(strings(&["-sigalgs", "ed25519:ecdsa_secp256r1_sha256"]));
        let ran = session(&server(EC, &tls12), &full, b"");
        assert_eq!(
            line(&ran.client_out, "Client Certificate Types"),
            Some("RSA sign, ECDSA sign"),
            "{ran}"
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
            Some(shared.join(":").as_str()),
            "{ran}"
        );
        assert_eq!(
            line(&ran.client_out, "Requested Signature Algorithms"),
            Some(requested),
            "{ran}"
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
        assert_eq!(ran.client_code, 0, "{ran}");
        assert_eq!(
            line(&ran.client_err, "Protocol version"),
            Some("TLSv1.3"),
            "{ran}"
        );
        let ran = session(
            &strings(&["-brief", "-nocert", "-psk", psk]),
            &strings(&["-brief", "-tls1_2", "-psk", psk]),
            b"",
        );
        assert_eq!(ran.client_code, 0, "{ran}");
        assert_eq!(
            line(&ran.client_err, "Protocol version"),
            Some("TLSv1.2"),
            "{ran}"
        );
        assert!(
            line(&ran.client_err, "Ciphersuite").is_some_and(|suite| suite.contains("PSK")),
            "{ran}"
        );
        let ran = session(
            &strings(&["-brief", "-nocert"]),
            &strings(&["-brief", "-psk", psk]),
            b"",
        );
        assert_eq!(ran.client_code, 1, "{ran}");
        assert!(ran.server_err.contains("ERROR\n"), "{ran}");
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
            assert_eq!(ran.client_code, 0, "{ran}");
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
            assert_eq!(line(&ran.client_err, "Ciphersuite"), Some(suite), "{ran}");
        }
    }

    /// A file of OCSP part 1's fixtures: an Ed25519 CA, `ca`, and the
    /// leaves it issued, `leaf16` (serial 0x10) and `leaf17` (0x11), with
    /// `ca`'s responses: `ca-no-nonce.der` (0x10 good, no nextUpdate, with
    /// `ca`'s certificate) and `ca.der` (0x10 good, 0x11 revoked).
    fn ocsp_fixture(relative: &str) -> String {
        format!(
            "{}/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/{relative}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    /// A stapling server of `leaf` and the client options that trust its
    /// CA.
    fn stapling(leaf: &str, version: &str, extra: &[&str]) -> (Vec<String>, Vec<String>) {
        let mut server = vec![
            "-cert".to_string(),
            ocsp_fixture(&format!("certs/{leaf}.pem")),
            "-key".into(),
            ocsp_fixture(&format!("keys/{leaf}.pem")),
            version.into(),
        ];
        server.extend(strings(extra));
        let client = vec!["-CAfile".to_string(), ocsp_fixture("certs/ca.pem")];
        (server, client)
    }

    const RULE: &str = "======================================";

    #[test]
    fn the_client_prints_what_the_server_stapled_in_each_version() {
        let response = ocsp_fixture("responses/ca-no-nonce.der");
        for (version, head, none) in [
            (
                "-tls1_3",
                "OCSP responses: number of responses: 1",
                "OCSP responses: no responses sent",
            ),
            (
                "-tls1_2",
                "OCSP response: ",
                "OCSP response: no OCSP response received",
            ),
        ] {
            let (server, mut client) = stapling("leaf16", version, &["-status_file", &response]);
            client.push("-status".into());
            let ran = session(&server, &client, b"");
            let block: Vec<&str> = ran
                .client_out
                .lines()
                .skip_while(|line| !line.starts_with("OCSP response"))
                .take_while(|line| *line != "---")
                .collect();
            assert_eq!(block.first(), Some(&head), "{ran}");
            assert_eq!(block.get(1), Some(&RULE), "{ran}");
            assert!(block.contains(&"    Cert Status: good"), "{ran}");
            assert!(block.contains(&"-----END CERTIFICATE-----"), "{ran}");
            assert_eq!(block[block.len() - 2..], ["", RULE], "{ran}");
            // A server with nothing to staple, and a client that does not
            // ask, which the server staples nothing for.
            let (server, mut client) = stapling("leaf16", version, &[]);
            client.push("-status".into());
            let ran = session(&server, &client, b"");
            assert!(ran.client_out.lines().any(|line| line == none), "{ran}");
            let (server, client) = stapling("leaf16", version, &["-status_file", &response]);
            let ran = session(&server, &client, b"");
            assert!(!ran.client_out.contains("OCSP response"), "{ran}");
            // -brief prints no block.
            let (server, mut client) = stapling("leaf16", version, &["-status_file", &response]);
            client.extend(strings(&["-status", "-brief"]));
            let ran = session(&server, &client, b"");
            assert!(!ran.client_out.contains("OCSP response"), "{ran}");
        }
        // A response for another certificate (serial 0x10 under `int`) is
        // stapled to none; the one that names leaf16 is, in either order.
        let other = ocsp_fixture("responses/int-resp.der");
        for (files, stapled) in [
            (vec![other.as_str()], false),
            (vec![other.as_str(), response.as_str()], true),
        ] {
            let mut extra = Vec::new();
            for file in &files {
                extra.extend(["-status_file", file]);
            }
            let (server, mut client) = stapling("leaf16", "-tls1_3", &extra);
            client.push("-status".into());
            let ran = session(&server, &client, b"");
            let line = if stapled {
                "OCSP responses: number of responses: 1"
            } else {
                "OCSP responses: no responses sent"
            };
            assert!(ran.client_out.lines().any(|l| l == line), "{ran}");
        }
    }

    #[test]
    fn a_tls12_cache_miss_needs_an_offered_session() {
        // A client of TLS 1.2 alone offers no session ID, which the oracle
        // counts as no lookup; one of both offers a session ID.
        for (client_version, misses) in [("-tls1_2", 0), ("-no_ssl3", 1)] {
            let mut server = identity("ed25519");
            server.push("-tls1_2".into());
            let mut client = vec!["-CAfile".to_string(), fixture("self/ed25519.pem")];
            client.push(client_version.into());
            let ran = session(&server, &client, b"");
            let line = format!("{misses:4} session cache misses");
            assert!(ran.server_out.lines().any(|l| l == line), "{ran}");
        }
    }

    #[test]
    fn status_file_failures_and_verbose_lines_go_to_stderr() {
        let response = ocsp_fixture("responses/ca-no-nonce.der");
        let missing = ocsp_fixture("responses/missing.der");
        let garbage = ocsp_fixture("inputs/index.txt");
        for (extra, lines) in [
            (
                vec!["-status_file", missing.as_str()],
                vec![
                    format!("Can't open \"{missing}\" for reading, No such file or directory"),
                    format!("cert_status: Cannot open OCSP response file {missing}"),
                ],
            ),
            (
                vec!["-status_file", garbage.as_str()],
                vec![format!(
                    "cert_status: Error reading OCSP response from file {garbage}"
                )],
            ),
            (
                vec!["-status_file", response.as_str(), "-status_verbose"],
                vec![
                    "cert_status: callback called".to_string(),
                    "cert_status: ocsp response sent:".into(),
                    "cert_status: number of responses: 1".into(),
                    "OCSP Response Data:".into(),
                ],
            ),
            (
                vec!["-status_file", missing.as_str(), "-status_verbose"],
                vec![
                    "cert_status: callback called".to_string(),
                    format!("cert_status: Cannot open OCSP response file {missing}"),
                    "cert_status: ocsp response sent:".into(),
                    "cert_status: number of responses: -1".into(),
                ],
            ),
        ] {
            let (server, mut client) = stapling("leaf16", "-tls1_3", &extra);
            client.push("-status".into());
            let ran = session(&server, &client, b"");
            let printed: Vec<&str> = ran
                .server_err
                .lines()
                .filter(|line| lines.iter().any(|expected| expected == line))
                .collect();
            assert_eq!(printed, lines, "{ran}");
            let stapled = !extra.contains(&missing.as_str()) && !extra.contains(&garbage.as_str());
            assert_eq!(
                ran.client_out.contains("number of responses: 1"),
                stapled,
                "{ran}"
            );
        }
    }

    /// An HTTP responder on a loopback port that answers each POST with
    /// `response`, or, with none, keeps each connection and answers
    /// nothing, for `connections` connections, each awaited for at most
    /// [`DEADLINE`].
    fn responder(response: Option<Vec<u8>>, connections: usize) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("address").port();
        listener.set_nonblocking(true).expect("non-blocking");
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..connections {
                let start = Instant::now();
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(_) if start.elapsed() < DEADLINE => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => return,
                    }
                };
                if stream.set_nonblocking(false).is_err() {
                    return;
                }
                let Some(response) = &response else {
                    held.push(stream);
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                    head.push(byte[0]);
                }
                let length = String::from_utf8_lossy(&head)
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                let _ = stream.read_exact(&mut body);
                let answer = format!(
                    "HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\n\r\n",
                    response.len()
                );
                let _ = stream.write_all(answer.as_bytes());
                let _ = stream.write_all(response);
            }
            // Long past -status_timeout, so a server that ignored it would
            // wait this long.
            std::thread::sleep(Duration::from_secs(20));
            drop(held);
        });
        port
    }

    #[test]
    fn status_asks_the_responder_for_each_handshake() {
        let response =
            std::fs::read(ocsp_fixture("responses/ca-no-nonce.der")).expect("a response");
        let ca = ocsp_fixture("certs/ca.pem");
        let answering = format!("http://127.0.0.1:{}/ocsp", responder(Some(response), 1));
        let silent = format!("http://127.0.0.1:{}/", responder(None, 1));
        for (extra, lines, stapled) in [
            (
                vec!["-status_verbose", "-status_url", &answering, "-CAfile", &ca],
                vec![
                    "cert_status: callback called",
                    "cert_status: ocsp response sent:",
                    "cert_status: number of responses: 1",
                ],
                true,
            ),
            (
                vec![
                    "-status",
                    "-status_url",
                    "http://127.0.0.1:1/",
                    "-CAfile",
                    &ca,
                ],
                vec![
                    "Error querying OCSP responder",
                    "cert_status: error querying responder",
                ],
                false,
            ),
            (
                vec!["-status_verbose", "-CAfile", &ca],
                vec![
                    "cert_status: callback called",
                    "cert_status: no AIA and no default responder URL",
                    "cert_status: ocsp response sent:",
                    "cert_status: number of responses: 1",
                    "cert_status: no ocsp response for certificate with index 0",
                ],
                false,
            ),
            (
                vec!["-status", "-status_url", "http://127.0.0.1:1/"],
                vec!["cert_status: Can't retrieve issuer certificate."],
                false,
            ),
            (
                vec![
                    "-status",
                    "-status_url",
                    &silent,
                    "-status_timeout",
                    "1",
                    "-CAfile",
                    &ca,
                ],
                vec![
                    "Error querying OCSP responder",
                    "cert_status: error querying responder",
                ],
                false,
            ),
        ] {
            let (server, mut client) = stapling("leaf16", "-tls1_2", &extra);
            client.push("-status".into());
            let started = Instant::now();
            let ran = session(&server, &client, b"");
            assert!(started.elapsed() < Duration::from_secs(10), "{ran}");
            assert_eq!(
                ran.server_err
                    .lines()
                    .filter(|line| line.contains("cert_status") || line.contains("querying"))
                    .collect::<Vec<_>>(),
                lines,
                "{ran}"
            );
            assert_eq!(
                ran.client_out.lines().any(|line| line == "OCSP response: "),
                stapled,
                "{ran}"
            );
        }
        let (code, _, err) = run(&["s_server", "-status_url", "ftp://x/"], b"");
        assert_eq!(
            (code, err.as_str()),
            (1, "Error parsing -status_url argument\n")
        );
    }

    #[test]
    fn ocsp_check_leaf_requires_a_good_verified_status() {
        let good = ocsp_fixture("responses/ca-no-nonce.der");
        let revoked = ocsp_fixture("responses/ca.der");
        let failed = "verify error:num=74:OCSP verification failed";
        for (leaf, version, response, ok) in [
            ("leaf16", "-tls1_3", Some(&good), true),
            ("leaf17", "-tls1_3", Some(&revoked), false),
            ("leaf17", "-tls1_3", Some(&good), false),
            ("leaf16", "-tls1_3", None, false),
            // TLS 1.2's chain is checked before its CertificateStatus.
            ("leaf16", "-tls1_2", Some(&good), false),
        ] {
            let extra: Vec<&str> = match response {
                Some(file) => vec!["-status_file", file.as_str()],
                None => Vec::new(),
            };
            let (server, mut client) = stapling(leaf, version, &extra);
            client.push("-ocsp_check_leaf".into());
            let ran = session(&server, &client, b"");
            let lines: Vec<&str> = ran.client_err.lines().collect();
            if ok {
                assert!(!lines.contains(&failed), "{ran}");
                assert!(
                    ran.client_out.contains("Verify return code: 0 (ok)"),
                    "{ran}"
                );
            } else {
                // The status check comes before the path's own steps.
                let first = lines
                    .iter()
                    .position(|line| line.starts_with("depth="))
                    .unwrap_or(lines.len());
                let leaf_line = format!("depth=0 CN={leaf}");
                assert_eq!(
                    lines.get(first..first + 3),
                    Some(&[leaf_line.as_str(), failed, "verify return:1"][..]),
                    "{ran}"
                );
                // TLS 1.3 prints the code in the summary, TLS 1.2 in the
                // session it made.
                let code = match version {
                    "-tls1_2" => "    Verify return code: 74 (OCSP verification failed)",
                    _ => "Verify return code: 74 (OCSP verification failed)",
                };
                assert!(ran.client_out.lines().any(|line| line == code), "{ran}");
            }
            assert_eq!(ran.client_code, 0, "{ran}");
        }
        // -ocsp_check_all checks every certificate below the anchor: here
        // leaf16 alone, under `ca`.
        let (server, mut client) = stapling("leaf16", "-tls1_3", &["-status_file", &good]);
        client.push("-ocsp_check_all".into());
        let ran = session(&server, &client, b"");
        assert!(!ran.client_err.contains(failed), "{ran}");
        // Under -verify_return_error the failure ends the handshake with
        // certificate_unknown, as the oracle's client ends it.
        let (server, mut client) =
            stapling("leaf17", "-tls1_3", &["-status_file", &revoked, "-msg"]);
        client.extend(strings(&["-ocsp_check_leaf", "-verify_return_error"]));
        let ran = session(&server, &client, b"");
        assert_eq!(ran.client_code, 1, "{ran}");
        assert!(ran.client_err.contains(failed), "{ran}");
        assert!(
            ran.server_out.contains("fatal certificate_unknown"),
            "{ran}"
        );
    }

    /// The trust of the self-signed EC certificate, full output.
    fn trusting_ec(extra: &[&str]) -> Vec<String> {
        let mut args = strings(&["-CAfile", &fixture(&format!("self/{EC}.pem"))]);
        args.extend(strings(extra));
        args
    }

    #[test]
    fn no_ticket_sends_tls13_tickets_that_are_prefixed_ids() {
        let dir = scratch("stateful");
        let file = dir.join("stateful.pem");
        let _ = std::fs::remove_file(&file);
        let path = file.to_str().unwrap_or_default();
        // The page ends the connection once the client has its tickets.
        let ran = sessions_at(
            &server(EC, &["-www", "-tls1_3", "-no_ticket", "-id_prefix", "abc"]),
            "127.0.0.1",
            &[(trusting_ec(&["-ign_eof", "-sess_out", path]), GET.to_vec())],
        );
        assert!(ran.server_err.contains("id_prefix 'abc' set.\n"), "{ran}");
        let [(_, out, _)] = ran.clients.as_slice() else {
            panic!("one client:\n{ran}");
        };
        let ticket = out
            .split("    TLS session ticket:\n")
            .nth(1)
            .unwrap_or_else(|| panic!("a ticket:\n{ran}"));
        assert!(ticket.starts_with("    0000 - 61 62 63 "), "{ran}");
        assert!(
            ticket
                .lines()
                .nth(1)
                .is_some_and(|line| line.starts_with("    0010 - "))
        );
        assert_eq!(ticket.lines().nth(2), Some(""), "32 bytes:\n{ran}");
    }

    #[test]
    fn no_cache_sends_tls12_no_session_id() {
        let ran = session(
            &server(EC, &["-tls1_2", "-no_cache"]),
            &trusting_ec(&["-no_ticket"]),
            b"",
        );
        assert!(ran.client_out.contains("\n    Session-ID: \n"), "{ran}");
        let ran = session(
            &server(EC, &["-tls1_2"]),
            &trusting_ec(&["-no_ticket"]),
            b"",
        );
        assert!(!ran.client_out.contains("\n    Session-ID: \n"), "{ran}");
    }

    const GET: &[u8] = b"GET / HTTP/1.0\r\n\r\n";

    #[test]
    fn the_page_shows_the_session_id_context() {
        let get = GET;
        for (context, shown) in [(None, "01000000"), (Some("abc"), "616263")] {
            let mut args = vec!["-www", "-tls1_3", "-num_tickets", "0"];
            args.extend(context.iter().flat_map(|context| ["-context", *context]));
            let ran = session(&server(EC, &args), &trusting_ec(&["-ign_eof"]), get);
            assert!(
                ran.client_out
                    .contains(&format!("    Session-ID-ctx: {shown}\n")),
                "{ran}"
            );
        }
    }

    #[test]
    fn a_context_over_32_bytes_fails_each_connection() {
        let ran = session(
            &server(EC, &["-context", "0123456789abcdef0123456789abcdefX"]),
            &trusting_ec(&[]),
            b"",
        );
        assert_ne!(ran.client_code, 0, "{ran}");
        assert!(
            ran.server_err
                .contains("Error setting session id context\n"),
            "{ran}"
        );
    }

    #[test]
    fn recv_max_early_data_ends_early_data_over_it() {
        let dir = scratch("recv-early");
        let file = dir.join("session.pem");
        let _ = std::fs::remove_file(&file);
        let path = file.to_str().unwrap_or_default();
        // The 0-RTT data is the page's request, 18 bytes.
        let early = dir.join("early.txt");
        let _ = std::fs::write(&early, GET);
        let early = early.to_str().unwrap_or_default();
        for (limit, ends) in [("5", true), ("18", false)] {
            let _ = std::fs::remove_file(&file);
            let ran = sessions_at(
                &server(
                    EC,
                    &[
                        "-www",
                        "-tls1_3",
                        "-early_data",
                        "-recv_max_early_data",
                        limit,
                    ],
                ),
                "127.0.0.1",
                &[
                    (trusting_ec(&["-ign_eof", "-sess_out", path]), GET.to_vec()),
                    // The client stays past its stdin's end for the
                    // server's answer: the page, or the alert that ends
                    // the handshake after it, which a client that left at
                    // stdin's end could miss on a busy machine.
                    (
                        trusting_ec(&["-ign_eof", "-sess_in", path, "-early_data", early]),
                        b"\r\n\r\n".to_vec(),
                    ),
                ],
            );
            let [_, (code, out, _)] = ran.clients.as_slice() else {
                panic!("two clients:\n{ran}");
            };
            assert!(out.contains("Early data was accepted"), "{limit}:\n{ran}");
            assert_eq!(*code != 0, ends, "{limit}:\n{ran}");
        }
    }

    /// The type and length of each record in `bytes`.
    fn record_heads(bytes: &[u8]) -> Vec<(u8, usize)> {
        let mut heads = Vec::new();
        let mut at = 0;
        while let Some(head) = bytes.get(at..at + 5) {
            let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
            heads.push((head[0], len));
            at += 5 + len;
        }
        heads
    }

    #[test]
    fn an_early_data_chunk_past_the_session_s_limit_is_not_sent() {
        // 201 bytes under a session of 200: after the ClientHello and the
        // compatibility change_cipher_spec, s_client sends no data, only
        // internal_error under the 0-RTT keys, 2 bytes, its type and a
        // 16-byte tag, as the oracle does.
        let dir = scratch("early-over");
        let file = dir.join("session.pem");
        let _ = std::fs::remove_file(&file);
        let path = file.to_str().unwrap_or_default();
        let early = dir.join("early.txt");
        let _ = std::fs::write(&early, [b'x'; 201]);
        let early = early.to_str().unwrap_or_default();
        let ran = sessions_at(
            &server(
                EC,
                &["-www", "-tls1_3", "-early_data", "-max_early_data", "200"],
            ),
            "127.0.0.1",
            &[(trusting_ec(&["-ign_eof", "-sess_out", path]), GET.to_vec())],
        );
        assert!(file.is_file(), "a session:\n{ran}");
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("address").port();
        listener.set_nonblocking(true).expect("non-blocking");
        let reader = std::thread::spawn(move || {
            let start = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(_) if start.elapsed() < DEADLINE => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return Vec::new(),
                }
            };
            let mut sent = Vec::new();
            if stream.set_nonblocking(false).is_ok() {
                let _ = stream.set_read_timeout(Some(DEADLINE));
                let _ = stream.read_to_end(&mut sent);
            }
            sent
        });
        let args = trusting_ec(&["-sess_in", path, "-early_data", early]);
        let (code, _, err) = client_at("127.0.0.1", port, &args, b"");
        let sent = reader.join().expect("reads");
        assert_eq!(code, 1, "{err}");
        assert!(err.contains("Error writing early data"), "{err}");
        let heads = record_heads(&sent);
        assert_eq!(heads.len(), 3, "{heads:?}");
        assert_eq!((heads[0].0, heads[1]), (22, (20, 1)), "{heads:?}");
        assert_eq!(heads[2], (23, 2 + 1 + 16), "{heads:?}");
    }

    #[test]
    fn psk_session_runs_tls13_on_a_sha384_session() {
        let dir = scratch("psk-session");
        let file = dir.join("session.pem");
        let _ = std::fs::remove_file(&file);
        let path = file.to_str().unwrap_or_default();
        let pin = ["-ciphersuites", "TLS_AES_256_GCM_SHA384"];
        let mut first = trusting_ec(&["-ign_eof", "-sess_out", path]);
        first.extend(strings(&pin));
        sessions_at(
            &server(EC, &["-www", "-tls1_3"]),
            "127.0.0.1",
            &[(first, GET.to_vec())],
        );
        // The server takes the client's first suite, which must have the
        // session's hash.
        let ran = session(
            &strings(&["-nocert", "-psk_session", path]),
            &strings(&["-psk_session", path, pin[0], pin[1]]),
            b"",
        );
        assert!(
            ran.client_out
                .contains("Reused, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"),
            "{ran}"
        );
        assert!(ran.client_out.contains("\nServer certificate\n"), "{ran}");
        assert!(ran.server_out.contains("\nClient certificate\n"), "{ran}");
        assert!(ran.server_out.contains("\nReused session-id\n"), "{ran}");
    }

    #[test]
    fn asctime_writes_utc_with_its_weekday() {
        assert_eq!(super::asctime(0), "Thu Jan  1 00:00:00 1970");
        assert_eq!(super::asctime(-1), "Wed Dec 31 23:59:59 1969");
        assert_eq!(super::asctime(1_796_870_799), "Thu Dec 10 02:46:39 2026");
        assert_eq!(super::asctime(951_782_400), "Tue Feb 29 00:00:00 2000");
    }
}
