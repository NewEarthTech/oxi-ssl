//! `s_client`: a TLS client over TCP (openssl-s_client(1)).
//!
//! The command reads its options as the oracle does, then sets the
//! connection up in the oracle's order, each step reporting its own
//! failure: the protocol flags, the pre-shared key, the passphrase, the
//! client's key, certificate and chain, the CRLs, the `SSL_CONF` lists in
//! command-line order, ALPN, the server name, the trust store, and the key
//! log, the `-sess_in` session, and the server name. It connects, sends
//! the `-early_data` file as 0-RTT data when the session allows it, runs
//! the handshake, prints the summary `-brief` or the full one asks for,
//! and then passes stdin to the server and the server's data to stdout
//! until stdin ends (unless `-ign_eof`), the server closes, or `Q` starts a
//! line. Each session the server gives goes to `-sess_out` as it arrives,
//! and the full output prints it. `-reconnect` makes five more connections
//! first, which resume when the protocol allows it.
//!
//! The socket is TCP, or a Unix-domain socket with `-unix`, reached
//! through an HTTP proxy's `CONNECT` with `-proxy`; `-starttls` runs the
//! protocol's own dialogue on it before the handshake (`net/starttls.rs`),
//! and `-nbio` makes it non-blocking. Everything a peer sends before TLS
//! is read through `net/plain.rs`'s bounds.
//!
//! What the TLS library does not expose is left out and listed in
//! docs/research/cli-s-client-server.md: renegotiation.

use std::collections::VecDeque;
use std::sync::Arc;

use oxi_ssl::rand::SystemRng;
use oxi_ssl::tls::{
    Alert, AlertDescription, CertifiedKey, CipherSuite, ClientConfig, Connection, ContentType,
    Direction, EarlyData, Error as TlsError, ExtendedCertificate, Message, MessageCallback,
    MessageKind, NamedGroup, ProtocolVersion, SavedSession, SignatureScheme, write_plaintext,
};
use oxi_ssl::x509::name::NameOptions;
use oxi_ssl::x509::{Certificate, Purpose};

use super::params::Providers;
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::keys::file::KeySource;
use crate::keys::file::read_secret_capped;
use crate::keys::pass;
use crate::net::address::{self, Family, HostPort, Unparsed};
use crate::net::chains::{self, Chains};
use crate::net::hello;
use crate::net::input;
use crate::net::keylog::KeyLogFile;
use crate::net::link::{self, Arrival, Link};
use crate::net::msg::{self, MsgLog, MsgOptions};
use crate::net::names;
use crate::net::options::{self, Settings, Tls};
use crate::net::output;
use crate::net::proxy;
use crate::net::session::{self, Arrivals, Session};
use crate::net::socket::Socket;
use crate::net::starttls::{self, Protocol};
use crate::net::status::{self, Required};
use crate::net::summary;
use crate::net::verifier::{Checker, Detail, Verdict};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};
use crate::stream::MAX_INPUT;
use crate::verification::{
    Stop, Trust, VALIDATION, Validation, certificates, join, load_certificates, load_crls,
    read_file, store_path,
};

pub(super) const SPEC: Spec = Spec {
    command: "s_client",
    usage: "[options] [host:port]",
    entries: &ENTRIES,
};

const HEAD: [Entry; 112] = [
    Entry::Section("General options"),
    Entry::flag("help", "Display this summary"),
    Entry::Section("Network options"),
    Entry::opt("host", Value::Str, "Use -connect instead"),
    Entry::opt("port", Value::Positive, "Use -connect instead"),
    Entry::opt(
        "connect",
        Value::Str,
        "TCP/IP where to connect; default: 4433)",
    ),
    Entry::opt(
        "proxy",
        Value::Str,
        "Connect to via specified proxy to the real server",
    ),
    Entry::opt("proxy_user", Value::Str, "UserID for proxy authentication"),
    Entry::opt(
        "proxy_pass",
        Value::Str,
        "Proxy authentication password source",
    ),
    Entry::opt(
        "unix",
        Value::Str,
        "Connect over the specified Unix-domain socket",
    ),
    Entry::flag("4", "Use IPv4 only"),
    Entry::flag("6", "Use IPv6 only"),
    Entry::Section("Identity options"),
    Entry::opt("cert", Value::InFile, "Client certificate file to use"),
    Entry::opt(
        "certform",
        Value::PemDer,
        "Client certificate file format (PEM/DER/P12); has no effect",
    ),
    Entry::opt(
        "cert_chain",
        Value::InFile,
        "Client certificate chain file (in PEM format)",
    ),
    Entry::opt(
        "key",
        Value::Str,
        "Private key file to use; default: -cert file",
    ),
    Entry::opt("keyform", Value::Format, "Key format (DER/PEM)"),
    Entry::opt(
        "pass",
        Value::Str,
        "Private key and cert file pass phrase source",
    ),
    Entry::opt(
        "verify",
        Value::Positive,
        "Turn on peer certificate verification, set depth",
    ),
    Entry::opt(
        "nameopt",
        Value::Str,
        "Certificate subject/issuer name printing options",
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
    Entry::opt("psk_identity", Value::Str, "PSK identity"),
    Entry::opt("psk", Value::Str, "PSK in hex (without 0x)"),
    Entry::opt(
        "psk_session",
        Value::InFile,
        "File to read PSK SSL session from",
    ),
    Entry::opt(
        "name",
        Value::Str,
        "Hostname to use for \"-starttls lmtp\", \"-starttls smtp\" or \"-starttls xmpp[-server]\"",
    ),
    Entry::Section("Session options"),
    Entry::flag(
        "reconnect",
        "Drop and re-make the connection with the same Session-ID",
    ),
    Entry::opt("sess_out", Value::OutFile, "File to write SSL session to"),
    Entry::opt("sess_in", Value::InFile, "File to read SSL session from"),
    Entry::Section("Input/Output options"),
    Entry::flag("crlf", "Convert LF from terminal into CRLF"),
    Entry::flag("quiet", "No s_client output"),
    Entry::flag("ign_eof", "Ignore input eof (default when -quiet)"),
    Entry::flag("no_ign_eof", "Don't ignore input eof"),
    Entry::opt(
        "starttls",
        Value::Str,
        "Use the appropriate STARTTLS command before starting TLS",
    ),
    Entry::opt(
        "xmpphost",
        Value::Str,
        "Alias of -name option for \"-starttls xmpp[-server]\"",
    ),
    Entry::flag(
        "brief",
        "Restrict output to brief summary of connection parameters",
    ),
    Entry::flag("prexit", "Print session information when the program exits"),
    Entry::flag(
        "no-interactive",
        "Don't run the client in the interactive mode",
    ),
    Entry::Section("OCSP stapling options"),
    Entry::flag(
        "status",
        "Sends a certificate status request to the server (OCSP stapling) The server response (if any) will be printed out.",
    ),
    Entry::flag(
        "ocsp_check_leaf",
        "Require checking leaf certificate status, attempting to use OCSP stapling first",
    ),
    Entry::flag(
        "ocsp_check_all",
        "Require checking status of full chain, attempting to use OCSP stapling first",
    ),
    Entry::Section("Debug options"),
    Entry::flag("showcerts", "Show all certificates sent by the server"),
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
    Entry::flag("nocommands", "Do not use interactive command letters"),
    Entry::flag("adv", "Advanced command mode"),
    Entry::opt(
        "servername",
        Value::Str,
        "Set TLS extension servername (SNI) in ClientHello (default)",
    ),
    Entry::flag(
        "noservername",
        "Do not send the server name (SNI) extension in the ClientHello",
    ),
    Entry::flag(
        "ignore_unexpected_eof",
        "Do not treat lack of close_notify from a peer as an error",
    ),
    Entry::opt(
        "alpn",
        Value::Str,
        "Enable ALPN extension, considering named protocols supported (comma-separated list)",
    ),
    Entry::flag("nbio", "Use non-blocking IO"),
    Entry::Section("Protocol and version options"),
    Entry::flag("tls1", "Just use TLSv1"),
    Entry::flag("tls1_1", "Just use TLSv1.1"),
    Entry::flag("tls1_2", "Just use TLSv1.2"),
    Entry::flag("tls1_3", "Just use TLSv1.3"),
    Entry::opt("early_data", Value::InFile, "File to send as early data"),
    Entry::flag("enable_pha", "Enable post-handshake-authentication"),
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
    Entry::flag("fallback_scsv", "Send the fallback SCSV"),
    Entry::flag("grease", "Send GREASE values in ClientHello (RFC 8701)"),
    Entry::opt(
        "maxfraglen",
        Value::Positive,
        "Enable Maximum Fragment Length Negotiation (len values: 512, 1024, 2048 and 4096)",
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
    Entry::flag(
        "prioritize_chacha",
        "Prioritize ChaCha ciphers when preferred by clients",
    ),
    Entry::flag(
        "strict",
        "Enforce strict certificate checks as per TLS standard",
    ),
    Entry::Section("Validation options"),
];

const TAIL: [Entry; 10] = [
    Entry::opt("CRL", Value::InFile, "CRL file to use"),
    Entry::opt(
        "CRLform",
        Value::PemDer,
        "CRL format (PEM or DER); default PEM",
    ),
    Entry::flag(
        "verify_return_error",
        "Close connection on verification error",
    ),
    Entry::flag("verify_quiet", "Restrict verify output to errors"),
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
    Entry::Param("host:port", "Where to connect; same as -connect option"),
];

const ENTRIES: [Entry; 165] = join(&[&HEAD, &chains::CLIENT_ENTRIES, &VALIDATION, &TAIL]);

/// How much the command prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Output {
    /// The full summary on stdout and every verify step on stderr.
    Full,
    /// `-brief`: the short summary on stderr.
    Brief,
    /// `-quiet`: verify errors alone.
    Quiet,
}

/// An `s_client` command line.
struct Request<'a> {
    target: HostPort,
    /// Whether the last `-connect` or target named a host and port both
    /// oracles find malformed or ambiguous, which ends the command once the
    /// options are read.
    target_malformed: bool,
    /// `-connect` or a `host:port` parameter, which `-proxy` needs.
    connect_given: bool,
    /// An option that names an internet address (`-connect`, `-host`,
    /// `-port`, `-4`, `-6`, or the parameter), which `-unix` excludes.
    internet: bool,
    /// `-unix`.
    unix: Option<&'a [u8]>,
    /// `-4` or `-6`.
    family: Family,
    /// Both `-4` and `-6`.
    both_families: bool,
    proxy: Option<&'a [u8]>,
    proxy_user: Option<&'a [u8]>,
    proxy_pass: Option<&'a [u8]>,
    starttls: Option<Protocol>,
    /// `-name` or `-xmpphost`.
    name: Option<&'a [u8]>,
    prexit: bool,
    no_interactive: bool,
    adv: bool,
    providers: Providers,
    servername: Option<&'a [u8]>,
    noservername: bool,
    cert: Option<&'a [u8]>,
    cert_chain: Option<&'a [u8]>,
    key: Option<&'a [u8]>,
    keyform: Option<FileFormat>,
    pass: Option<&'a [u8]>,
    names: NameOptions,
    trust: Trust<'a>,
    /// The separate stores, `-build_chain`, `-crl_download`,
    /// `-requestCAfile` and the extended certificates.
    chains: Chains<'a>,
    validation: Validation,
    crls: Vec<&'a [u8]>,
    return_error: bool,
    /// `-verify`'s depth, past which a failure ends the check.
    verify_depth: Option<usize>,
    verify_quiet: bool,
    tls: Tls<'a>,
    /// `-msg` and `-msgfile`.
    msg: MsgOptions,
    reconnect: bool,
    sess_out: Option<&'a [u8]>,
    sess_in: Option<&'a [u8]>,
    /// `-psk_session`: a session file whose key TLS 1.3 offers.
    psk_session: Option<&'a [u8]>,
    early_data: Option<&'a [u8]>,
    crlf: bool,
    brief: bool,
    quiet: bool,
    ign_eof: Option<bool>,
    showcerts: bool,
    nocommands: bool,
    enable_pha: bool,
    /// `-status`, or one of the checks that imply it.
    status: bool,
    /// `-ocsp_check_leaf` or `-ocsp_check_all`.
    ocsp_check: Option<Required>,
    grease: bool,
    fallback_scsv: bool,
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

    fn ign_eof(&self) -> bool {
        self.ign_eof.unwrap_or(self.quiet)
    }

    /// Whether stdin carries commands, in the basic mode (a line's first
    /// letter) or with `-adv` the advanced one (`{cmd}`), as the oracle's
    /// does when interactive, which `-ign_eof`, `-quiet` and
    /// `-nocommands` leave.
    fn commands(&self) -> bool {
        !self.ign_eof() && !self.quiet && !self.nocommands
    }
}

/// Runs `s_client`, then writes `-writerand`'s file, whatever the exit.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = client(args, &mut random, io);
    random.finish(code, io)
}

fn client(args: &[Vec<u8>], random: &mut RandomState, io: &mut Io<'_>) -> u8 {
    let mut request = match parse(args, random, io) {
        Ok(request) => request,
        Err(Stop(code)) => return code,
    };
    let msg = request.msg.log();
    let setup = match prepare(&request, random, msg, io) {
        Ok(setup) => setup,
        Err(Stop(code)) => return code,
    };
    session(&request, &setup, io)
}

fn parse<'a>(
    args: &'a [Vec<u8>],
    random: &mut RandomState,
    io: &mut Io<'_>,
) -> Result<Request<'a>, Stop> {
    let mut request = Request {
        target: HostPort {
            host: "localhost".to_string(),
            port: address::DEFAULT_PORT.to_string(),
        },
        target_malformed: false,
        connect_given: false,
        internet: false,
        unix: None,
        family: Family::Any,
        both_families: false,
        proxy: None,
        proxy_user: None,
        proxy_pass: None,
        starttls: None,
        name: None,
        prexit: false,
        no_interactive: false,
        adv: false,
        providers: Providers::default(),
        servername: None,
        noservername: false,
        cert: None,
        cert_chain: None,
        key: None,
        keyform: None,
        pass: None,
        names: NameOptions::new(),
        trust: Trust::default(),
        chains: Chains::default(),
        validation: Validation::new()?,
        crls: Vec::new(),
        return_error: false,
        verify_depth: None,
        verify_quiet: false,
        tls: Tls::default(),
        msg: MsgOptions::default(),
        reconnect: false,
        sess_out: None,
        sess_in: None,
        psk_session: None,
        early_data: None,
        crlf: false,
        brief: false,
        quiet: false,
        ign_eof: None,
        showcerts: false,
        nocommands: false,
        enable_pha: false,
        status: false,
        ocsp_check: None,
        grease: false,
        fallback_scsv: false,
    };
    let usage =
        |error: &ParseError, io: &mut Io<'_>| Stop(usage_error("s_client", &SPEC, error, io));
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
    let params = parser.params();
    match params.as_slice() {
        [] => {}
        [target] => {
            set_target(&mut request, target);
            request.connect_given = true;
            request.internet = true;
        }
        [first, ..] => return Err(usage(&ParseError::Extra(first.to_vec()), io)),
    }
    Ok(request)
}

/// Takes the host and port `value` names, keeping the last ones for a
/// value that is not text, and noting one that is malformed.
fn set_target(request: &mut Request<'_>, value: &[u8]) {
    match HostPort::parse(value) {
        Ok(target) => {
            request.target = target;
            request.target_malformed = false;
        }
        Err(Unparsed::Malformed) => request.target_malformed = true,
        Err(Unparsed::NotText) => request.target_malformed = false,
    }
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
    if request.validation.option("s_client", name, value, io)?
        || request.trust.option(name, value)
        || request.chains.option("s_client", name, value, io)?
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
    match name {
        "maxfraglen" => {
            let len = crate::verification::number(value);
            match u16::try_from(len) {
                Ok(len @ (512 | 1024 | 2048 | 4096)) => request.tls.maxfraglen = Some(len),
                // The oracle's line has no newline before the hint.
                _ => {
                    let line =
                        format!("s_client: Max Fragment Len {len} is out of permitted values");
                    let _ = std::io::Write::write_all(&mut *io.stderr, line.as_bytes());
                    say!(io.stderr, "s_client: Use -help for summary.");
                    return Err(Stop(1));
                }
            }
        }
        "connect" => {
            set_target(request, value);
            request.connect_given = true;
            request.internet = true;
        }
        "host" => {
            request.target.host = String::from_utf8_lossy(value).into_owned();
            request.internet = true;
        }
        "port" => {
            request.target.port = String::from_utf8_lossy(value).into_owned();
            request.internet = true;
        }
        "4" | "6" => {
            let family = if name == "4" { Family::V4 } else { Family::V6 };
            request.both_families |= request.family != Family::Any && request.family != family;
            request.family = family;
            request.internet = true;
        }
        "unix" => request.unix = Some(value),
        "proxy" => request.proxy = Some(value),
        "proxy_user" => request.proxy_user = Some(value),
        "proxy_pass" => request.proxy_pass = Some(value),
        "starttls" => {
            let Some(protocol) = Protocol::parse(value) else {
                say!(io.stderr, "s_client: Value must be one of:");
                for (known, _) in starttls::PROTOCOLS {
                    say!(io.stderr, "\t", known);
                }
                return Err(Stop(1));
            };
            request.starttls = Some(protocol);
        }
        "name" | "xmpphost" => request.name = Some(value),
        "prexit" => request.prexit = true,
        "no-interactive" => request.no_interactive = true,
        "adv" => request.adv = true,
        "provider" => request
            .providers
            .load("s_client", value, io)
            .map_err(Stop)?,
        "propquery" => request.providers.query(value),
        "provparam" => {
            request
                .providers
                .take("s_client", "provparam", value, io)
                .map_err(Stop)?;
        }
        "cert" => request.cert = Some(value),
        "cert_chain" => request.cert_chain = Some(value),
        "key" => request.key = Some(value),
        "keyform" => request.keyform = FileFormat::parse(value).ok(),
        "pass" => request.pass = Some(value),
        "verify" => {
            let number = crate::verification::number(value);
            // The depth past which a failure ends the check; unlike
            // `-verify_depth` it leaves the chain's length alone.
            request.verify_depth = Some(usize::try_from(number).unwrap_or(0));
            // Said as the option is read, unless -brief or -quiet came
            // before it, as `s_server` says it.
            if !request.brief && !request.quiet {
                say!(io.stderr, format!("verify depth is {number}"));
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
        "servername" => request.servername = Some(value),
        "noservername" => request.noservername = true,
        "reconnect" => request.reconnect = true,
        "sess_out" => request.sess_out = Some(value),
        "sess_in" => request.sess_in = Some(value),
        "psk_session" => request.psk_session = Some(value),
        "early_data" => request.early_data = Some(value),
        "crlf" => request.crlf = true,
        "quiet" => request.quiet = true,
        "brief" => request.brief = true,
        "ign_eof" => request.ign_eof = Some(true),
        "no_ign_eof" => request.ign_eof = Some(false),
        "showcerts" => request.showcerts = true,
        "nocommands" => request.nocommands = true,
        "enable_pha" => request.enable_pha = true,
        "status" => request.status = true,
        "grease" => request.grease = true,
        "fallback_scsv" => request.fallback_scsv = true,
        "ocsp_check_leaf" => {
            request.status = true;
            if request.ocsp_check.is_none() {
                request.ocsp_check = Some(Required::Leaf);
            }
        }
        "ocsp_check_all" => {
            request.status = true;
            request.ocsp_check = Some(Required::All);
        }
        // `-certform` and `-CRLform` change nothing: both read PEM or DER,
        // and `-provider-path` names where providers that oxi-ssl does not
        // load would be.
        _ => {}
    }
    Ok(())
}

/// What the connections share once the command line is set up.
struct Setup {
    /// `-proxy_pass`'s password.
    proxy_password: Option<zeroize::Zeroizing<Vec<u8>>>,
    /// The extended certificates' checks, printed as each handshake makes
    /// them.
    checks: Option<Arc<chains::Checks>>,
    /// `None` when the flags leave no version oxi-ssl speaks: the oracle
    /// fails such a handshake with "no protocols available", once it has
    /// connected, and so does `s_client`.
    config: Option<Arc<ClientConfig>>,
    checker: Arc<Checker>,
    sni: Option<String>,
    /// The client's sessions, `-sess_in`'s among them.
    sessions: Arc<Arrivals>,
    /// `-msg`'s callback.
    msg: Option<Arc<MsgLog>>,
    /// The verify result of the last connection's chain, which the
    /// sessions it gives carry, as the oracle's do.
    verify_result: std::sync::atomic::AtomicU64,
    /// `-sess_in`'s TLS 1.3 session, which `-early_data` sends under.
    early_session: Option<EarlySession>,
    /// The certificate of `-psk_session`'s session, which the oracle
    /// prints as the server's when the server takes the session's key.
    psk_peer: Option<Certificate>,
    /// That session's verify result, which the sessions a handshake on its
    /// key gives carry, as the oracle's do.
    psk_verify_result: u64,
    /// Whether `-requestCAfile` names more than a ClientHello holds, so
    /// that none can be built: the oracle fails each handshake there.
    names_too_long: bool,
    /// The schemes of the certificate `-strict` holds to the check, whose
    /// key signs with them.
    held_schemes: Option<Vec<SignatureScheme>>,
}

/// Writes out the `-msg` lines waiting for stdout, before anything the
/// command prints after a call into the connection.
fn drain(setup: &Setup, io: &mut Io<'_>) {
    msg::drain(setup.msg.as_deref(), io.stdout);
}

/// Sets up what the connections need, reporting the first failure as
/// the oracle does, in its order.
fn prepare(
    request: &Request<'_>,
    random: &RandomState,
    msg: Option<Arc<MsgLog>>,
    io: &mut Io<'_>,
) -> Result<Setup, Stop> {
    if request.both_families {
        say!(io.stderr, "s_client: Can't use both -4 and -6");
        say!(io.stderr, "s_client: Use -help for summary.");
        return Err(Stop(1));
    }
    if request.unix.is_some() && request.internet {
        say!(
            io.stderr,
            "s_client: Intermixed protocol flags (unix and internet domains)"
        );
        return Err(Stop(1));
    }
    if request.proxy.is_some() && request.unix.is_none() && !request.connect_given {
        say!(
            io.stderr,
            "s_client: -proxy requires use of -connect or target parameter"
        );
        say!(io.stderr, "s_client: Use -help for summary.");
        return Err(Stop(1));
    }
    random.load(io).map_err(Stop)?;
    if request.servername.is_some() && request.noservername {
        say!(
            io.stderr,
            "s_client: Can't use -servername and -noservername together"
        );
        say!(io.stderr, "s_client: Use -help for summary.");
        return Err(Stop(1));
    }
    // Malformed or ambiguous addresses, refused before any lookup: the
    // server's first, then the proxy's.
    if request.target_malformed {
        say!(
            io.stderr,
            "s_client: -connect argument or target parameter malformed or ambiguous"
        );
        return Err(Stop(1));
    }
    if request
        .proxy
        .is_some_and(|proxy| HostPort::parse(proxy) == Err(Unparsed::Malformed))
    {
        say!(
            io.stderr,
            "s_client: -proxy argument malformed or ambiguous"
        );
        return Err(Stop(1));
    }
    let proxy_password = match request.proxy_pass {
        Some(source) => {
            pass::fetch(
                "s_client",
                Some(source),
                None,
                "Error getting proxy password",
                io,
            )
            .map_err(|_| Stop(1))?
            .input
        }
        None => None,
    };
    let psk = request.tls.psk_key(b"Client_identity").map_err(|line| {
        if let Some(line) = line {
            say!(io.stderr, line);
        }
        Stop(1)
    })?;
    let passphrase = match request.pass {
        Some(source) => {
            let fetched = pass::fetch(
                "s_client",
                Some(source),
                None,
                "Error getting private key password",
                io,
            )
            .map_err(|_| Stop(1))?;
            fetched.input
        }
        None => None,
    };
    let client_key = match request.key.or(request.cert) {
        Some(path) => {
            let source = KeySource {
                path: Some(path),
                format: request.keyform,
                description: None,
                passphrase: passphrase.as_deref().map(Vec::as_slice),
            };
            Some(
                source
                    .private_key_as(
                        "client certificate private key",
                        &request.providers.codecs(),
                        io,
                    )
                    .map_err(|_| Stop(1))?,
            )
        }
        None => None,
    };
    drop(passphrase);
    let client_certificate = match request.cert {
        Some(name) => Some(load_certificate(name, "client certificate", io)?),
        None => None,
    };
    let given_chain = match request.cert_chain {
        Some(name) => {
            const WHAT: &str = "certificates of client certificate chain";
            request.providers.store_opens(name, WHAT, io)?;
            Some(load_certificates(name, WHAT, io)?)
        }
        None => None,
    };
    let mut trust_crls = Vec::new();
    for name in &request.crls {
        request.providers.store_opens(name, "CRL", io)?;
        trust_crls.push(load_crls(name, "CRL", io)?);
    }
    let extended = request.chains.load_extended(io)?;
    // The oracle makes its TLS context here, which fails with no line of
    // its own when the providers loaded hold none of its algorithms.
    if !request.providers.fetch() {
        return Err(Stop(1));
    }
    let settings = request.tls.settings().map_err(|line| {
        say!(io.stderr, line);
        Stop(1)
    })?;
    request.tls.fragments("s_client").map_err(|line| {
        say!(io.stderr, line);
        Stop(1)
    })?;
    // Under `-crl_download` the CRLs a check uses are those it downloads:
    // the oracle passes over `-CRL`'s, so they neither stop a download nor
    // count.
    if request.chains.crl_download {
        trust_crls.clear();
    }
    let (verify_store, chain_store) = request.chains.load_stores(
        &trust_crls,
        "Error loading store locations for server cert verification and client cert chain building",
        io,
    )?;
    let requested_names = match request.chains.request_ca_file {
        Some(name) => Some(chains::authority_names(name).ok_or_else(|| {
            say!(io.stderr, "Error loading CA names");
            Stop(1)
        })?),
        None => None,
    };
    let psk_session = match request.psk_session {
        Some(name) => {
            let now = u64::try_from(crate::verification::now()).unwrap_or(0);
            Some(session::psk_session(name, now).map_err(|line| {
                say!(io.stderr, line);
                Stop(1)
            })?)
        }
        None => None,
    };
    let alpn = match request.tls.alpn {
        Some(value) => Some(names::alpn(value).ok_or_else(|| {
            say!(io.stderr, "Error parsing -alpn argument");
            Stop(1)
        })?),
        None => None,
    };
    let mut trust = Trust {
        ca_file: request.trust.ca_file,
        ca_path: request.trust.ca_path,
        ca_store: request.trust.ca_store,
        no_ca_file: request.trust.no_ca_file,
        no_ca_path: request.trust.no_ca_path,
        trusted: None,
        crls: trust_crls,
    };
    trust.crls.shrink_to_fit();
    let store = trust.load().map_err(|_| {
        say!(
            io.stderr,
            "Error setting default locations for trusted certificates"
        );
        Stop(1)
    })?;
    // The client's chain is completed from the chain store, or the trust
    // store without one; `-build_chain` refuses a chain it cannot verify.
    let own_store = chain_store.as_ref().unwrap_or(&store);
    let client_certified = match (client_key, client_certificate) {
        (Some(key), Some(leaf)) => {
            let chain = chains::chain_for(
                &leaf,
                given_chain.as_deref(),
                own_store,
                request.chains.build,
            )
            .ok_or_else(|| {
                say!(io.stderr, "error building certificate chain");
                Stop(1)
            })?;
            Some(CertifiedKey::new(chain, key).map_err(|_| {
                say!(io.stderr, "error setting certificate");
                Stop(1)
            })?)
        }
        _ => None,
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
            say!(io.stderr, "error setting certificate");
            Stop(1)
        })?;
    let keylog = match request.tls.keylog {
        Some(name) => Some(Arc::new(
            KeyLogFile::open(&crate::opts::path(name)).map_err(|_| {
                say!(io.stderr, "Error writing keylog file ", name);
                Stop(1)
            })?,
        )),
        None => None,
    };
    let saved = match request.sess_in {
        Some(name) => Some(read_session(name, io)?),
        None => None,
    };
    let sni = match request.servername {
        Some(name) => match std::str::from_utf8(name) {
            Ok(text) if !text.is_empty() && text.is_ascii() => Some(text.to_string()),
            _ => {
                say!(io.stderr, "Unable to set TLS servername extension.");
                return Err(Stop(1));
            }
        },
        None if request.noservername => None,
        None => request.target.sni().map(String::from),
    };
    let sessions = Arc::new(Arrivals::new());
    let mut early_session = None;
    // A session the TLS library will not resume (a failed verification,
    // no extended master secret, a TLS 1.3 external PSK) leaves a full
    // handshake, where the oracle resumes.
    // The session as `sess_id` reads it, a start time of 0 now among
    // them, which is what the TLS library resumes.
    if let Some(Ok(saved)) = saved
        .as_ref()
        .map(|session| SavedSession::from_der(&session.to_resumable_der()))
    {
        if let SavedSession::Tls13(ticket) = &saved {
            early_session = Some(EarlySession {
                suite: ticket.suite(),
                peer: ticket.server_certificates().first().cloned(),
                misnamed: ticket.max_early_data() > 0 && !ticket.early_data_goes_to(sni.as_deref()),
            });
        }
        sessions.load(sni.as_deref(), saved);
    }
    let detail = match request.output() {
        Output::Full if !request.verify_quiet => Detail::Full,
        _ => Detail::Errors,
    };
    let checker = Arc::new(
        Checker::new(
            verify_store.unwrap_or(store),
            request.validation.clone(),
            Purpose::SslServer,
            request.return_error,
            detail,
            request.names.flags(),
        )
        .ocsp_check(request.ocsp_check)
        .crl_download(request.chains.crl_download)
        .depth(request.verify_depth),
    );
    let mut builder = ClientConfig::builder(checker.clone())
        .status_request(request.status)
        .session_store(sessions.clone())
        .tls12_session_tickets(!request.tls.no_ticket)
        .post_handshake_auth(request.enable_pha)
        .early_data(request.early_data.is_some())
        .grease(request.grease)
        .fallback_scsv(request.fallback_scsv);
    builder = options::client(&settings, &request.tls, builder);
    if let Some(alpn) = &alpn {
        let protocols: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
        builder = builder.alpn_protocols(&protocols);
    }
    if let Some(name) = &sni {
        builder = builder.server_name(name);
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
    let identity = request.tls.psk_identity.unwrap_or(b"Client_identity");
    if let Some(psk) = psk_session
        .as_ref()
        .and_then(|session| session.external_psk(identity))
    {
        builder = builder.tls13_psk(psk);
    }
    let mut held_schemes = None;
    if let Some(certified) = client_certified {
        builder = if request.tls.strict && checks.is_none() {
            held_schemes = Some(certified.schemes().to_vec());
            // `-strict` holds the certificate to the check `-xcert`'s get,
            // unprinted, and given its `-cert_chain` alone: 4.1.1 sends
            // none that fails it, in either version.
            builder
                .extended_client_certificates(
                    vec![ExtendedCertificate::new(
                        certified,
                        given_chain.unwrap_or_default(),
                    )],
                    Arc::new(chains::Unreported),
                )
                .strict(true)
        } else {
            builder.client_certificate(certified)
        };
    }
    if let Some(chains::Requested::Names(names)) = &requested_names {
        builder = builder.certificate_authorities(names);
    }
    if let Some(checks) = &checks {
        builder = builder
            .extended_client_certificates(extended, checks.clone())
            .strict(request.tls.strict);
    }
    let config = if settings.versions.is_empty() {
        None
    } else {
        Some(Arc::new(builder.build().map_err(|_| {
            say!(io.stderr, "Error setting up the TLS client");
            Stop(1)
        })?))
    };
    Ok(Setup {
        proxy_password,
        checks,
        config,
        checker,
        sni,
        sessions,
        msg,
        verify_result: std::sync::atomic::AtomicU64::new(0),
        early_session,
        psk_verify_result: psk_session.as_ref().map_or(0, Session::verify_result),
        psk_peer: psk_session.and_then(|session| session.peer().cloned()),
        names_too_long: matches!(requested_names, Some(chains::Requested::TooLong)),
        held_schemes,
    })
}

/// The `-sess_in` file's session, as `sess_id` would read it: `Can't
/// open session file NAME` otherwise.
fn read_session(name: &[u8], io: &mut Io<'_>) -> Result<Session, Stop> {
    let now = u64::try_from(crate::verification::now()).unwrap_or(0);
    let session = std::fs::File::open(crate::opts::path(name))
        .ok()
        .and_then(session::read)
        .and_then(|bytes| Session::from_pem(&bytes, now));
    session.ok_or_else(|| {
        say!(io.stderr, "Can't open session file ", name);
        Stop(1)
    })
}

/// Writes each session that has arrived to `-sess_out`, and returns them,
/// oldest first, as `sess_id` reads them.
fn arrived(request: &Request<'_>, setup: &Setup, io: &mut Io<'_>) -> Vec<Session> {
    let now = u64::try_from(crate::verification::now()).unwrap_or(0);
    let mut sessions = Vec::new();
    for der in setup.sessions.take_arrived() {
        let Some(mut session) = Session::from_der(&der, now) else {
            continue;
        };
        session.set_verify_result(
            setup
                .verify_result
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        if let Some(name) = request.sess_out
            && write_session(name, &session).is_err()
        {
            say!(io.stderr, "Error writing session file ", name);
        }
        sessions.push(session);
    }
    sessions
}

/// Writes `session` to `name` as PEM, readable by its owner alone, as it
/// holds the master secret.
fn write_session(name: &[u8], session: &Session) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    std::io::Write::write_all(
        &mut options.open(crate::opts::path(name))?,
        session.to_pem().as_bytes(),
    )
}

/// The first certificate of a file, named `what` in the messages.
fn load_certificate(name: &[u8], what: &str, io: &mut Io<'_>) -> Result<Certificate, Stop> {
    let bytes = read_file(&store_path(name), name, what, io)?;
    certificates(&bytes).into_iter().next().ok_or_else(|| {
        say!(io.stderr, "Could not find or decode ", what, " from ", name);
        Stop(1)
    })
}

/// How one connection ended.
enum Ended {
    /// Go on with the next connection of `-reconnect`.
    Reconnect,
    /// `-adv`'s `{reconnect}`: make another connection, resuming.
    Again,
    /// The command is done, with this exit code.
    Done(u8),
}

fn session(request: &Request<'_>, setup: &Setup, io: &mut Io<'_>) -> u8 {
    let (events, received) = input::channel();
    let mut pumping = false;
    let mut pending = VecDeque::new();
    let connections = if request.reconnect { 6 } else { 1 };
    let mut id = 0u64;
    loop {
        if id > 0 && id < connections && request.output() == Output::Full {
            say!(io.stdout, "drop connection and then reconnect");
        }
        let mut socket = match open_socket(request) {
            Ok(socket) => socket,
            Err(error) => {
                say!(io.stderr, format!("connect:errno={}", error.errno));
                if request.prexit {
                    unstarted_summary(request, setup, (0, 0), io);
                }
                return 1;
            }
        };
        if request.tls.nbio && socket.set_nonblocking(true).is_err() {
            return 1;
        }
        // Stdin is read from a descriptor of its own, opened once the
        // first socket has the descriptor the oracle's gets.
        if !pumping {
            pending = input::pump_stdin(io, &events);
            pumping = true;
        }
        if request.output() == Output::Full {
            if let Some(peer) = socket.peer_ip() {
                say!(io.stderr, format!("Connecting to {peer}"));
            }
            say!(io.stdout, format!("CONNECTED({:08X})", socket.descriptor()));
        }
        let (counts, echo) = match before_tls(request, setup, &mut socket, io) {
            Ok(done) => done,
            Err(counts) => {
                unstarted_summary(request, setup, counts, io);
                if request.prexit {
                    unstarted_summary(request, setup, counts, io);
                }
                return 1;
            }
        };
        let Ok(reader) = socket.try_clone() else {
            return 1;
        };
        let last = id + 1 >= connections;
        let ended = std::thread::scope(|scope| {
            let reader = input::pump_socket(scope, id, reader, events.clone());
            let mut link = Link::new(
                id,
                socket,
                &received,
                std::mem::take(&mut pending),
                reader,
                request.tls.nbio,
            );
            link.count_before_tls(counts.0, counts.1);
            let ended = connection(request, setup, &mut link, id, last, &echo, io);
            pending = link.into_pending();
            ended
        });
        id += 1;
        match ended {
            Ended::Reconnect | Ended::Again => {}
            Ended::Done(code) => return code,
        }
    }
}

/// Connects as the command line asks: to the Unix-domain socket `-unix`
/// names, or to `-proxy`'s address or the server's, of `-4`'s or `-6`'s
/// family.
fn open_socket(request: &Request<'_>) -> Result<Socket, address::ConnectError> {
    if let Some(path) = request.unix {
        return address::connect_unix(&crate::opts::path(path));
    }
    let target = match request.proxy {
        Some(proxy) => HostPort::parse(proxy).map_err(|_| address::ConnectError { errno: 22 })?,
        None => request.target.clone(),
    };
    address::connect(&target, request.family)
}

/// The socket as [`crate::net::plain::Plain`] reads and writes it: through a non-blocking
/// socket's refusals.
struct Waiting<'s>(&'s mut Socket);

impl std::io::Read for Waiting<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.receive(buffer)
    }
}

impl std::io::Write for Waiting<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.send_all(bytes).map(|()| bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(self.0)
    }
}

/// The bytes read and written before the handshake.
type Counts = (usize, usize);

/// What comes before the handshake: the proxy's tunnel, then the STARTTLS
/// dialogue. Gives the bytes read and written, which the oracle counts
/// among the handshake's, and the dialogue's buffer the oracle prints
/// again at the end; `Err` with the counts when either failed, after the
/// oracle's lines.
fn before_tls(
    request: &Request<'_>,
    setup: &Setup,
    socket: &mut Socket,
    io: &mut Io<'_>,
) -> Result<(Counts, Vec<u8>), Counts> {
    let mut counts = (0, 0);
    if request.proxy.is_some() && request.unix.is_none() {
        let connect = proxy::request(
            &request.target.host,
            &request.target.port,
            request.proxy_user,
            setup.proxy_password.as_deref().map(Vec::as_slice),
        );
        let tunnel = proxy::open(&mut Waiting(socket), &connect);
        counts = (tunnel.read, tunnel.written);
        if let Some(why) = tunnel.refused {
            say!(io.stderr, b"s_client: ", why);
            return Err(counts);
        }
    }
    let Some(protocol) = request.starttls else {
        return Ok((counts, Vec::new()));
    };
    let host = request.target.host.as_bytes();
    let dialogue = starttls::run(
        protocol,
        &mut Waiting(socket),
        request.name,
        host,
        &mut *io.stderr,
    );
    counts = (counts.0 + dialogue.read, counts.1 + dialogue.written);
    if dialogue.proceed {
        Ok((counts, dialogue.echo))
    } else {
        Err(counts)
    }
}

/// The full summary of a connection whose handshake never began, as the
/// oracle prints it when a proxy or a STARTTLS dialogue failed, and for
/// `-prexit` when the connect failed: no peer, no suite, and TLS 1.3's
/// lines whatever the versions asked for.
fn unstarted_summary(
    request: &Request<'_>,
    setup: &Setup,
    counts: (usize, usize),
    io: &mut Io<'_>,
) {
    if request.output() != Output::Full {
        return;
    }
    if setup.config.is_none() {
        return;
    }
    // A connection of a bare configuration, which nothing reads: the
    // command's own may hold names past what a ClientHello holds, and its
    // ClientHello would go to `-msg` and take a ticket from the store.
    let Ok(config) = ClientConfig::builder(setup.checker.clone()).build() else {
        return;
    };
    let Ok(connection) = Connection::client(Arc::new(config), Box::new(SystemRng), link::now())
    else {
        return;
    };
    let verdict = Verdict::default();
    let summary = Summary {
        verdict: &verdict,
        psk_peer: None,
        first: true,
        session: None,
        unstarted: true,
        held: None,
        early: None,
    };
    full_summary(request, &connection, counts, &summary, io);
}

/// One connection: the handshake, its summary, and the data that
/// follows.
fn connection(
    request: &Request<'_>,
    setup: &Setup,
    link: &mut Link<'_>,
    id: u64,
    last: bool,
    echo: &[u8],
    io: &mut Io<'_>,
) -> Ended {
    let output = request.output();
    let Some(config) = &setup.config else {
        return Ended::Done(1);
    };
    let started = (!setup.names_too_long)
        .then(|| Connection::client(config.clone(), Box::new(SystemRng), link::now()).ok())
        .flatten();
    let Some(mut connection) = started else {
        // No ClientHello can be built: names past its list, or extensions
        // past their block. The oracle fails the handshake there, after
        // connecting, with internal_error in the clear, and prints the
        // summary of one that never began.
        let written = send_clear_internal_error(link, setup);
        drain(setup, io);
        let counts = (link.handshake_read, link.handshake_written + written);
        unstarted_summary(request, setup, counts, io);
        if request.prexit {
            unstarted_summary(request, setup, counts, io);
        }
        return Ended::Done(1);
    };
    if let (Some(name), 0) = (request.early_data, id) {
        let Ok(file) = std::fs::File::open(crate::opts::path(name)) else {
            say!(io.stderr, "Cannot open early data file");
            return Ended::Done(1);
        };
        // A session made for another name: the oracle refuses its 0-RTT
        // data before the ClientHello, which it never sends, and sends
        // internal_error in the clear instead.
        let misnamed = setup
            .early_session
            .as_ref()
            .is_some_and(|session| session.misnamed);
        let mut counts = (link.handshake_read, link.handshake_written);
        if misnamed {
            drop(connection.take_output());
            msg::drain(setup.msg.as_deref(), &mut std::io::sink());
            counts = (0, send_clear_internal_error(link, setup));
        }
        // A session that allows none sends none, and reads nothing; the
        // server's refusal drops what was sent: the oracle sends it no
        // second time.
        if misnamed
            || (connection.send_early_data(&[]).is_ok() && !early_data_fits(&mut connection, file))
        {
            // More than the session allows: the oracle fails as it writes
            // the chunk past that, after the ClientHello and the chunks it
            // allows, with internal_error under the 0-RTT keys.
            say!(io.stderr, "Error writing early data");
            let _ = link.flush(&mut connection);
            if !misnamed {
                counts = (link.handshake_read, link.written());
            }
            drain(setup, io);
            if request.output() == Output::Full {
                let verdict = Verdict::default();
                // The oracle's summary describes the session the data went
                // under, and the group of its first key share.
                let early = setup.early_session.as_ref().map(|session| EarlySummary {
                    session,
                    group: setup
                        .config
                        .as_deref()
                        .and_then(|config| config.key_shares().first().copied()),
                    rejected: !misnamed,
                });
                let summary = Summary {
                    verdict: &verdict,
                    psk_peer: None,
                    first: true,
                    session: None,
                    unstarted: false,
                    held: None,
                    early,
                };
                full_summary(request, &connection, counts, &summary, io);
            }
            return Ended::Done(1);
        }
    }
    let result = link.handshake(&mut connection);
    drain(setup, io);
    let verdict = setup.checker.take();
    let verify_result = match psk_peer(setup, &connection) {
        Some(_) => setup.psk_verify_result,
        None => verdict.failure.map_or(0, |failure| u64::from(failure.code)),
    };
    setup
        .verify_result
        .store(verify_result, std::sync::atomic::Ordering::Relaxed);
    // The oracle says so of a name it left out, not of one `-noservername`
    // asked it to leave out.
    if connection.server_extensions_read() && setup.sni.is_none() && !request.noservername {
        say!(io.stderr, "Can't use SSL_get_servername");
    }
    for line in &verdict.lines {
        say!(io.stderr, line);
    }
    for line in setup.checks.iter().flat_map(|checks| checks.take()) {
        say!(io.stderr, line);
    }
    // A certificate `-strict` held back still names the scheme it would
    // have signed with, as 4.1.1's stays chosen.
    let held = setup
        .held_schemes
        .as_ref()
        .filter(|_| connection.signature_scheme().is_none())
        .and_then(|schemes| {
            let requested = connection.requested_signature_schemes()?;
            schemes
                .iter()
                .copied()
                .find(|scheme| requested.contains(&scheme.code()))
        });
    let summary = Summary {
        verdict: &verdict,
        psk_peer: psk_peer(setup, &connection),
        first: id == 0,
        session: arrived(request, setup, io).pop(),
        unstarted: false,
        held,
        early: None,
    };
    let counts = (link.handshake_read, link.handshake_written);
    if result.is_err() {
        if output == Output::Full {
            full_summary(request, &connection, counts, &summary, io);
            if request.prexit {
                full_summary(request, &connection, counts, &summary, io);
            }
        }
        return Ended::Done(1);
    }
    if request.status && output == Output::Full {
        let block =
            status::client_block(connection.protocol_version(), connection.ocsp_responses());
        let _ = std::io::Write::write_all(io.stdout, &block);
    }
    match output {
        Output::Full => full_summary(request, &connection, counts, &summary, io),
        Output::Brief => brief_summary(request, &connection, &summary, io),
        Output::Quiet => {}
    }
    if !last {
        let _ = connection.close();
        let _ = link.flush(&mut connection);
        drain(setup, io);
        return Ended::Reconnect;
    }
    let ended = data(request, setup, &mut connection, link, echo, io);
    // `-prexit` prints the session again as the command ends.
    if request.prexit && output == Output::Full && matches!(ended, Ended::Done(_)) {
        full_summary(request, &connection, counts, &summary, io);
    }
    ended
}

/// What the full summary prints besides the connection's own values.
struct Summary<'a> {
    verdict: &'a Verdict,
    /// The certificate of `-psk_session`'s session, when the handshake ran
    /// on its key: the oracle prints it as the server's.
    psk_peer: Option<&'a Certificate>,
    /// Whether this is the first connection, which prints the whole
    /// summary; `-reconnect`'s others print the short form.
    first: bool,
    /// The TLS 1.2 session the handshake made or resumed.
    session: Option<Session>,
    /// Whether the handshake never began, which the oracle summarizes in
    /// TLS 1.3's lines whatever the versions asked for.
    unstarted: bool,
    /// The scheme the certificate `-strict` held back would have signed
    /// with, which 4.1.1's `-brief` names as its own.
    held: Option<SignatureScheme>,
    /// The session of `-early_data` that failed before the handshake.
    early: Option<EarlySummary<'a>>,
}

/// `-sess_in`'s TLS 1.3 session: its suite and the server's certificate,
/// and whether it allows 0-RTT data but was made for a name the server
/// acknowledged other than the one sent, under which the oracle refuses
/// `-early_data` (RFC 9846 §4.6.1).
struct EarlySession {
    suite: CipherSuite,
    peer: Option<Certificate>,
    misnamed: bool,
}

/// What the oracle's summary of a failed `-early_data` names: the session
/// the data went under, as for a resumption, the group of the client's
/// first key share, and whether the server could have refused the data,
/// which a chunk past what the session allows was sent after.
struct EarlySummary<'a> {
    session: &'a EarlySession,
    group: Option<NamedGroup>,
    rejected: bool,
}

/// `-brief`'s summary, on stderr.
fn brief_summary(
    request: &Request<'_>,
    connection: &Connection,
    summary: &Summary<'_>,
    io: &mut Io<'_>,
) {
    let verdict = summary.verdict;
    let flags = request.names.flags();
    say!(io.stderr, "CONNECTION ESTABLISHED");
    let version = connection
        .protocol_version()
        .unwrap_or(ProtocolVersion::Tls13);
    say!(
        io.stderr,
        "Protocol version: ",
        names::version_name(version)
    );
    say!(io.stderr, "Ciphersuite: ", suite_name(connection));
    if let Some(requested) = connection.requested_signature_schemes() {
        say!(
            io.stderr,
            "Requested Signature Algorithms: ",
            hello::names(requested, hello::sigalg_name)
        );
    }
    if let Some(scheme) = connection.signature_scheme().or(summary.held) {
        say!(io.stderr, "Own signature type: ", scheme.name());
    }
    let resumed = connection.is_resumed();
    let peer = summary
        .psk_peer
        .map_or(connection.peer_certificates(), core::slice::from_ref);
    match peer.first() {
        Some(leaf) => {
            say!(
                io.stderr,
                "Peer certificate: ",
                summary::name(leaf.subject(), flags)
            );
            if let Some(scheme) = connection.peer_signature_scheme().filter(|_| !resumed) {
                say!(io.stderr, "Hash used: ", names::digest_name(scheme));
                say!(io.stderr, "Signature type: ", scheme.name());
            }
            verification_line(verdict, io);
            if verdict.failure.is_none()
                && verdict.checked
                && let Some(host) = &request.validation.hostname
            {
                say!(io.stderr, "Verified peername: ", host);
            }
        }
        None => say!(io.stderr, "No peer certificate or raw public key"),
    }
    if version == ProtocolVersion::Tls12
        && !resumed
        && connection
            .tls12_cipher_suite()
            .is_some_and(names::uses_curves)
    {
        say!(
            io.stderr,
            "Supported Elliptic Curve Point Formats: uncompressed"
        );
    }
    match connection.group() {
        Some(group) => say!(io.stderr, names::key_exchange_line(group)),
        // A TLS 1.3 key exchange by the pre-shared key alone has no group.
        None if version == ProtocolVersion::Tls13 => {
            say!(io.stderr, "Negotiated TLS1.3 group NID: 0");
        }
        None => {}
    }
}

fn verification_line(verdict: &Verdict, io: &mut Io<'_>) {
    match verdict.failure {
        Some(failure) => say!(io.stderr, "Verification error: ", failure.text),
        None => say!(io.stderr, "Verification: OK"),
    }
}

/// The suite's name as the oracle prints it: TLS 1.3's IANA name, TLS
/// 1.2's OpenSSL name, or `(NONE)`.
fn suite_name(connection: &Connection) -> &'static str {
    connection
        .cipher_suite()
        .map(|suite| suite.name())
        .or_else(|| {
            connection
                .tls12_cipher_suite()
                .map(|suite| suite.openssl_name())
        })
        .unwrap_or("(NONE)")
}

/// The chunks the oracle reads `-early_data`'s file in and writes as
/// 0-RTT data, each whole or not at all.
const EARLY_DATA_CHUNK: usize = 16_384;

/// Sends `file` as 0-RTT data in chunks of [`EARLY_DATA_CHUNK`] bytes, each
/// whole or none of it, as the oracle writes it, and says whether the
/// session allowed all of it: a chunk past what it allows is not sent, and
/// ends the connection with `internal_error`. The file is read to at most
/// [`MAX_INPUT`] bytes and one more, so a file past that, such as
/// `/dev/zero` or an endless FIFO, sends a chunk past what any session
/// allows; a folder reads as nothing, as the oracle's sends nothing of one.
fn early_data_fits(connection: &mut Connection, file: std::fs::File) -> bool {
    let size = file.metadata().map_or(0, |metadata| metadata.len());
    let most = MAX_INPUT + 1;
    let Ok(data) = read_secret_capped(std::io::Read::take(file, most), size, most) else {
        return true;
    };
    data.chunks(EARLY_DATA_CHUNK)
        .all(|chunk| connection.send_whole_early_data(chunk).is_ok())
}

/// Sends `internal_error` as a record in the clear, as the oracle sends it
/// for its first record, under the ClientHello's record version, and
/// reports it to `-msg` as the oracle does: the record header under TLS
/// 1.0's version, the alert under TLS 1.3's. Returns the bytes written.
fn send_clear_internal_error(link: &mut Link<'_>, setup: &Setup) -> usize {
    let alert = Alert::new(AlertDescription::InternalError).encode();
    let mut record = Vec::new();
    let _ = write_plaintext(ContentType::Alert, 0x0301, &alert, &mut record);
    if let (Some(log), Some((header, _))) = (setup.msg.as_deref(), record.split_at_checked(5)) {
        for (version, kind, bytes) in [
            (0x0301, MessageKind::RecordHeader, header),
            (0x0304, MessageKind::Alert, &alert[..]),
        ] {
            log.message(&Message {
                direction: Direction::Sent,
                version,
                kind,
                bytes,
            });
        }
    }
    link.write_raw(&record);
    record.len()
}

/// The certificate of `-psk_session`'s session when `connection` resumed
/// TLS 1.3 on an external key, which only that session gives a
/// certificate.
fn psk_peer<'a>(setup: &'a Setup, connection: &Connection) -> Option<&'a Certificate> {
    let external = connection.is_resumed()
        && connection.psk_identity().is_some()
        && connection.protocol_version() == Some(ProtocolVersion::Tls13);
    setup.psk_peer.as_ref().filter(|_| external)
}

/// The full summary, on stdout; after `-reconnect`'s first connection, the
/// short form the oracle prints for the others.
fn full_summary(
    request: &Request<'_>,
    connection: &Connection,
    (handshake_read, handshake_written): (usize, usize),
    summary: &Summary<'_>,
    io: &mut Io<'_>,
) {
    let (verdict, first) = (summary.verdict, summary.first);
    let flags = request.names.flags();
    let settings = request.tls.settings().ok();
    let early = summary.early.as_ref();
    let peer = summary
        .psk_peer
        .or_else(|| early.and_then(|early| early.session.peer.as_ref()))
        .map_or(connection.peer_certificates(), core::slice::from_ref);
    let connected = connection.is_connected();
    let version = connection.protocol_version().unwrap_or(
        if !summary.unstarted
            && settings
                .as_ref()
                .is_some_and(|s| s.versions.first() == Some(&ProtocolVersion::Tls12))
        {
            ProtocolVersion::Tls12
        } else {
            ProtocolVersion::Tls13
        },
    );
    // A TLS 1.2 handshake that failed after the server's chain was taken,
    // as when the server refuses the client's own after its Finished: the
    // oracle's session holds the server's chain and the suite.
    let past_chain = !connected
        && version == ProtocolVersion::Tls12
        && verdict.refused_chain.is_empty()
        && !peer.is_empty();
    let described = connected || past_chain || early.is_some();
    if first {
        say!(io.stdout, "---");
        match peer.first() {
            Some(leaf) if described => {
                // A resumption receives no chain; the session keeps the
                // server's certificate alone.
                if !connection.is_resumed() && early.is_none() {
                    say!(io.stdout, "Certificate chain");
                    for line in summary::chain(peer, flags, request.showcerts) {
                        say!(io.stdout, line);
                    }
                    say!(io.stdout, "---");
                }
                if !request.showcerts || connection.is_resumed() {
                    say!(io.stdout, "Server certificate");
                    for line in summary::pem_lines(leaf) {
                        say!(io.stdout, line);
                    }
                }
                say!(io.stdout, "subject=", summary::name(leaf.subject(), flags));
                say!(io.stdout, "issuer=", summary::name(leaf.issuer(), flags));
                say!(io.stdout, "---");
            }
            _ => {
                // A chain the check refused is printed, though the
                // handshake ended at it and the session has no peer.
                if !verdict.refused_chain.is_empty() {
                    say!(io.stdout, "Certificate chain");
                    for line in summary::chain(&verdict.refused_chain, flags, request.showcerts) {
                        say!(io.stdout, line);
                    }
                    say!(io.stdout, "---");
                }
                say!(io.stdout, "no peer certificate available");
                say!(io.stdout, "---");
            }
        }
        authority_lines(connection, flags, io);
        requested_lines(connection, settings.as_ref(), io);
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
        match connection.group().or(early.and_then(|early| early.group)) {
            // The server chose the group, but its share was refused, or
            // never answered the share: there is no key of the peer's to
            // describe.
            Some(group)
                if connection.error() == Some(TlsError::InvalidKeyShare) || early.is_some() =>
            {
                say!(io.stdout, "Negotiated TLS1.3 group: ", group.name());
            }
            Some(group) => say!(io.stdout, names::key_exchange_line(group)),
            None if version == ProtocolVersion::Tls13 => {
                say!(io.stdout, "Negotiated TLS1.3 group NID: 0");
            }
            None => {}
        }
        say!(io.stdout, "---");
        say!(
            io.stdout,
            format!(
                "SSL handshake has read {handshake_read} bytes and written {handshake_written} bytes"
            )
        );
    }
    match verdict.failure {
        Some(failure) => say!(io.stdout, "Verification error: ", failure.text),
        None => say!(io.stdout, "Verification: OK"),
    }
    say!(io.stdout, "---");
    let new = if connection.is_resumed() {
        "Reused"
    } else {
        "New"
    };
    // A TLS 1.2 handshake that ended at the server's Certificate has no
    // suite in use yet, so the oracle names neither it nor its version.
    let refused12 = version == ProtocolVersion::Tls12 && !verdict.refused_chain.is_empty();
    let version_name = if (connected || connection.protocol_version().is_some() || early.is_some())
        && !refused12
    {
        names::version_name(version)
    } else {
        "(NONE)"
    };
    let suite = match early {
        _ if refused12 => "(NONE)",
        Some(early) => early.session.suite.name(),
        None => suite_name(connection),
    };
    say!(
        io.stdout,
        format!("{new}, {version_name}, Cipher is {suite}")
    );
    say!(io.stdout, "Protocol: ", names::version_name(version));
    if described
        && first
        && let Some(Ok(key)) = peer.first().map(Certificate::public_key)
    {
        say!(
            io.stdout,
            format!("Server public key is {} bit", summary::key_bits(&key))
        );
    }
    if version == ProtocolVersion::Tls13 {
        say!(io.stdout, "This TLS version forbids renegotiation.");
    } else {
        say!(io.stdout, "Secure Renegotiation IS supported");
    }
    say!(io.stdout, "Compression: NONE");
    say!(io.stdout, "Expansion: NONE");
    match connection.alpn_protocol() {
        Some(protocol) => say!(io.stdout, "ALPN protocol: ", protocol),
        None => say!(io.stdout, "No ALPN negotiated"),
    }
    let code = verdict.failure.map_or(0, |failure| failure.code);
    let text = verdict.failure.map_or("ok", |failure| failure.text);
    if refused12 {
        // The session the handshake started, which holds no suite, key
        // or verify result yet.
        for line in [
            "SSL-Session:",
            "    Protocol  : TLSv1.2",
            "    Cipher    : 0000",
            "    Session-ID: ",
            "    Session-ID-ctx: ",
            "    Master-Key: ",
            "    PSK identity: None",
            "    PSK identity hint: None",
            "    SRP username: None",
        ] {
            say!(io.stdout, line);
        }
        say!(
            io.stdout,
            format!("    Start Time: {}", crate::verification::now())
        );
        say!(io.stdout, "    Timeout   : 7200 (sec)");
        say!(io.stdout, "    Verify return code: 0 (ok)");
        let ems = if connection.extended_master_secret() {
            "yes"
        } else {
            "no"
        };
        say!(io.stdout, "    Extended master secret: ", ems);
    } else if let (ProtocolVersion::Tls12, true, Some(session)) =
        (version, connected, &summary.session)
    {
        let _ = io.stdout.write_all(&session.text());
    } else if version == ProtocolVersion::Tls12 && (connected || past_chain) {
        // A session the client cannot resume, whose master secret the TLS
        // library keeps inside.
        say!(io.stdout, "SSL-Session:");
        say!(io.stdout, "    Protocol  : TLSv1.2");
        say!(io.stdout, "    Cipher    : ", suite_name(connection));
        say!(io.stdout, "    Session-ID: ");
        say!(io.stdout, "    Session-ID-ctx: ");
        match connection.psk_identity() {
            Some(identity) => say!(io.stdout, "    PSK identity: ", identity),
            None => say!(io.stdout, "    PSK identity: None"),
        }
        say!(io.stdout, "    PSK identity hint: None");
        say!(io.stdout, "    SRP username: None");
        say!(
            io.stdout,
            format!("    Start Time: {}", crate::verification::now())
        );
        say!(io.stdout, "    Timeout   : 7200 (sec)");
        say!(
            io.stdout,
            format!("    Verify return code: {code} ({text})")
        );
        let ems = if connection.extended_master_secret() {
            "yes"
        } else {
            "no"
        };
        say!(io.stdout, "    Extended master secret: ", ems);
    }
    if version == ProtocolVersion::Tls13 {
        let line = match connection.early_data() {
            EarlyData::Accepted => "Early data was accepted",
            EarlyData::Rejected => "Early data was rejected",
            _ if early.is_some_and(|early| early.rejected) => "Early data was rejected",
            _ => "Early data was not sent",
        };
        say!(io.stdout, line);
        say!(io.stdout, format!("Verify return code: {code} ({text})"));
    }
    for line in request.tls.keying_material(connection) {
        say!(io.stdout, line);
    }
    say!(io.stdout, "---");
    say!(io.stdout, "ECH: NOT CONFIGURED: -103");
    say!(io.stdout, "---");
}

/// The certificate authorities the server's CertificateRequest named, by
/// their names, or the oracle's line for none.
fn authority_lines(
    connection: &Connection,
    flags: oxi_ssl::x509::name::NameFlags,
    io: &mut Io<'_>,
) {
    let names: Vec<oxi_ssl::x509::Name> = connection
        .requested_certificate_authorities()
        .unwrap_or_default()
        .iter()
        .filter_map(|der| oxi_ssl::x509::Name::from_der(der).ok())
        .collect();
    if names.is_empty() {
        say!(io.stdout, "No client certificate CA names sent");
        return;
    }
    say!(io.stdout, "Acceptable client certificate CA names");
    for name in &names {
        say!(io.stdout, summary::name(name, flags));
    }
}

/// The lines about the server's CertificateRequest: in TLS 1.2 the
/// certificate types, then the schemes it asked for and those of them the
/// client signs with (`-sigalgs`, or every scheme the TLS library has).
fn requested_lines(connection: &Connection, settings: Option<&Settings>, io: &mut Io<'_>) {
    if let Some(types) = connection.requested_certificate_types() {
        let names: Vec<String> = types.iter().map(|&kind| certificate_type(kind)).collect();
        say!(io.stdout, "Client Certificate Types: ", names.join(", "));
    }
    let Some(requested) = connection.requested_signature_schemes() else {
        return;
    };
    say!(
        io.stdout,
        "Requested Signature Algorithms: ",
        hello::names(requested, hello::sigalg_name)
    );
    let shared: Vec<u16> = requested
        .iter()
        .copied()
        .filter(|&code| {
            SignatureScheme::from_code(code).is_some_and(|scheme| {
                match settings.and_then(|settings| settings.sigalgs.as_ref()) {
                    Some(list) => list.contains(&scheme),
                    None => scheme.is_supported() || scheme.is_supported_tls12(),
                }
            })
        })
        .collect();
    say!(
        io.stdout,
        "Shared Requested Signature Algorithms: ",
        hello::names(&shared, hello::sigalg_name)
    );
}

/// A TLS 1.2 client certificate type by OpenSSL's name for it (RFC 5246
/// §7.4.4, RFC 8422 §5.5).
fn certificate_type(kind: u8) -> String {
    match kind {
        1 => "RSA sign".to_string(),
        2 => "DSA sign".to_string(),
        3 => "RSA fixed DH".to_string(),
        4 => "DSS fixed DH".to_string(),
        64 => "ECDSA sign".to_string(),
        65 => "RSA fixed ECDH".to_string(),
        66 => "ECDSA fixed ECDH".to_string(),
        other => format!("UNKNOWN ({other})"),
    }
}

/// What happened to the data phase.
#[derive(PartialEq, Eq)]
enum Next {
    Go,
    /// The connection ended; the oracle prints `DONE` when `done`.
    Stop {
        code: u8,
        done: bool,
    },
    /// `-adv`'s `{reconnect}`.
    Reconnect,
}

impl Next {
    const fn stop(code: u8) -> Self {
        Self::Stop { code, done: false }
    }

    const DONE: Self = Self::Stop {
        code: 0,
        done: true,
    };
}

/// Passes stdin to the server and the server's data to stdout until one
/// of them ends, and returns how the session ended. The dialogue's `echo`
/// goes to stderr at the end, before `DONE`, as the oracle prints it.
fn data(
    request: &Request<'_>,
    setup: &Setup,
    connection: &mut Connection,
    link: &mut Link<'_>,
    echo: &[u8],
    io: &mut Io<'_>,
) -> Ended {
    // `-no-interactive` reads no stdin: it closes at once, and reads what
    // the server sends until it closes too.
    let mut stdin_open = !request.no_interactive;
    if request.no_interactive {
        let _ = connection.close();
        let _ = link.flush(connection);
    }
    let mut plain = vec![0u8; input::CHUNK];
    tickets(request, setup, io);
    deliver(connection, &mut plain, io);
    loop {
        // A record that has come is read before the next event, as the
        // oracle reads one record at a time.
        let next = match link.receive_record(connection) {
            Some(result) => received(request, setup, connection, link, result, &mut plain, io),
            None => match link.next(stdin_open) {
                Arrival::Net(_) => Next::Go,
                Arrival::NetEnd(_) => net_end(request, connection, io),
                Arrival::Input(bytes) => input_chunk(request, connection, link, &bytes, io),
                Arrival::InputEnd => {
                    stdin_open = false;
                    if request.ign_eof() {
                        Next::Go
                    } else {
                        let _ = connection.close();
                        let _ = link.flush(connection);
                        Next::DONE
                    }
                }
            },
        };
        drain(setup, io);
        match next {
            Next::Go => {}
            Next::Reconnect => {
                let _ = connection.close();
                let _ = link.flush(connection);
                drain(setup, io);
                return Ended::Again;
            }
            Next::Stop { code, done } => {
                if !echo.is_empty() {
                    let _ = io.stderr.write_all(echo);
                }
                if done {
                    say!(io.stderr, "DONE");
                }
                let _ = io.stdout.flush();
                return Ended::Done(code);
            }
        }
    }
}

/// The server ended the stream: a close, when it sent `close_notify` or
/// `-ignore_unexpected_eof` takes its absence as one, and otherwise the
/// oracle's `unexpected eof` failure, which prints nothing but its error
/// stack.
fn net_end(request: &Request<'_>, connection: &mut Connection, io: &mut Io<'_>) -> Next {
    let ended = connection.end_of_input();
    if ended.is_err() && !request.tls.ignore_unexpected_eof && !connection.peer_closed() {
        return Next::stop(1);
    }
    server_closed(request, io)
}

/// One record from the server, which the connection took with `result`:
/// its `-msg` lines, the tickets it carried, and its data, through `plain`.
fn received(
    request: &Request<'_>,
    setup: &Setup,
    connection: &mut Connection,
    link: &mut Link<'_>,
    result: Result<(), oxi_ssl::tls::Error>,
    plain: &mut [u8],
    io: &mut Io<'_>,
) -> Next {
    let flushed = link.flush(connection);
    drain(setup, io);
    if flushed.is_err() {
        return Next::stop(1);
    }
    tickets(request, setup, io);
    deliver(connection, plain, io);
    match result {
        Err(_) => Next::stop(1),
        Ok(()) if connection.peer_closed() => {
            let _ = connection.close();
            let _ = link.flush(connection);
            drain(setup, io);
            server_closed(request, io)
        }
        Ok(()) => Next::Go,
    }
}

/// Saves the TLS 1.3 tickets that have arrived and, in the full output,
/// prints each as the oracle does when it reads one.
fn tickets(request: &Request<'_>, setup: &Setup, io: &mut Io<'_>) {
    for session in arrived(request, setup, io) {
        if request.output() == Output::Full {
            say!(io.stdout, "---");
            say!(io.stdout, "Post-Handshake New Session Ticket arrived:");
            let _ = io.stdout.write_all(&session.text());
            say!(io.stdout, "---");
            say!(io.stdout, "read R BLOCK");
        }
    }
}

/// Prints the data the server sent, read through `plain`, each piece in
/// one write ([`output::write_whole`]).
fn deliver(connection: &mut Connection, plain: &mut [u8], io: &mut Io<'_>) {
    loop {
        let read = connection.read(plain);
        if read == 0 {
            break;
        }
        let _ = output::write_whole(io.stdout, plain.get(..read).unwrap_or_default());
    }
    let _ = io.stdout.flush();
}

/// The server closed the connection: the full output says `closed`.
fn server_closed(request: &Request<'_>, io: &mut Io<'_>) -> Next {
    if request.output() == Output::Full {
        say!(io.stdout, "closed");
    }
    Next::stop(0)
}

/// A chunk of stdin: a command when it starts with one, or data; with
/// `-adv`, data with `{command}`s anywhere in it.
fn input_chunk(
    request: &Request<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    bytes: &[u8],
    io: &mut Io<'_>,
) -> Next {
    if request.commands() && request.adv {
        return advanced(request, connection, link, bytes, io);
    }
    if request.commands() {
        match bytes.first() {
            Some(b'Q') => {
                let _ = connection.close();
                let _ = link.flush(connection);
                return Next::DONE;
            }
            Some(&letter @ (b'k' | b'K')) => {
                say!(io.stderr, "KEYUPDATE");
                if connection.update_keys(letter == b'K').is_ok() {
                    let _ = link.flush(connection);
                }
                return Next::Go;
            }
            _ => {}
        }
    }
    send_data(request, connection, link, bytes)
}

/// Sends `bytes` to the server, with `-crlf`'s carriage returns.
fn send_data(
    request: &Request<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    bytes: &[u8],
) -> Next {
    if bytes.is_empty() {
        return Next::Go;
    }
    let data: Vec<u8> = if request.crlf {
        bytes
            .iter()
            .flat_map(|&byte| {
                if byte == b'\n' {
                    vec![b'\r', b'\n']
                } else {
                    vec![byte]
                }
            })
            .collect()
    } else {
        bytes.to_vec()
    };
    if connection.send(&data).is_err() || link.flush(connection).is_err() {
        return Next::stop(1);
    }
    Next::Go
}

/// `-adv`'s help, for the version in use: TLS 1.3 updates keys, TLS 1.2
/// renegotiates.
fn advanced_help(tls13: bool, io: &mut Io<'_>) {
    for line in [
        "Enter text to send to the peer followed by <enter>",
        "To issue a command insert {cmd} or {cmd:arg} anywhere in the text",
        "Entering {{ will send { to the peer",
        "The following commands are available",
        "  {help}: Get this help text",
        "  {quit}: Close the connection to the peer",
        "  {reconnect}: Reconnect to the peer",
    ] {
        say!(io.stderr, line);
    }
    if tls13 {
        for line in [
            "  {keyup:req|noreq}: Send a Key Update message",
            "                     Arguments:",
            "                     req   = peer update requested (default)",
            "                     noreq = peer update not requested",
        ] {
            say!(io.stderr, line);
        }
    } else {
        say!(io.stderr, "  {reneg}: Attempt to renegotiate");
    }
    say!(io.stderr, "");
}

/// A chunk of stdin in `-adv`'s mode (openssl-s_client(1), "Connected
/// commands (advanced)"): its text goes to the server, `{{` as `{`, and each
/// `{cmd}` or `{cmd:arg}` runs where it stands; a chunk that is one command
/// and its line end sends no line end. A `{` with no `}` after it on the
/// chunk drops the rest of the chunk.
fn advanced(
    request: &Request<'_>,
    connection: &mut Connection,
    link: &mut Link<'_>,
    bytes: &[u8],
    io: &mut Io<'_>,
) -> Next {
    let tls13 = connection.protocol_version() != Some(ProtocolVersion::Tls12);
    let mut text = Vec::new();
    let mut at = 0;
    let mut commands = 0usize;
    while let Some(&byte) = bytes.get(at) {
        if byte != b'{' {
            text.push(byte);
            at += 1;
            continue;
        }
        if bytes.get(at + 1) == Some(&b'{') {
            text.push(b'{');
            at += 2;
            continue;
        }
        let rest = bytes.get(at..).unwrap_or_default();
        let Some(close) = rest.iter().position(|&byte| byte == b'}') else {
            let next = send_data(request, connection, link, &std::mem::take(&mut text));
            if next != Next::Go {
                return next;
            }
            let _ = io
                .stderr
                .write_all(b"ERROR PROCESSING COMMAND. REST OF LINE IGNORED: ");
            let _ = io.stderr.write_all(rest);
            if !rest.ends_with(b"\n") {
                say!(io.stderr, "");
            }
            return Next::Go;
        };
        let next = send_data(request, connection, link, &std::mem::take(&mut text));
        if next != Next::Go {
            return next;
        }
        commands += 1;
        let inner = rest.get(1..close).unwrap_or_default();
        let (name, argument) = match inner.iter().position(|&byte| byte == b':') {
            Some(colon) => (
                inner.get(..colon).unwrap_or_default(),
                Some(inner.get(colon + 1..).unwrap_or_default()),
            ),
            None => (inner, None),
        };
        at += close + 1;
        match name {
            b"help" => advanced_help(tls13, io),
            b"quit" => {
                let _ = connection.close();
                let _ = link.flush(connection);
                return Next::DONE;
            }
            b"reconnect" => {
                say!(io.stderr, "RECONNECTING");
                return Next::Reconnect;
            }
            b"keyup" if tls13 => {
                let request_update = match argument {
                    None | Some(b"req") => true,
                    Some(b"noreq") => false,
                    Some(other) => {
                        say!(io.stderr, b"BAD ARGUMENT (COMMAND IGNORED): ", other);
                        continue;
                    }
                };
                say!(io.stderr, "KEYUPDATE");
                if connection.update_keys(request_update).is_ok() {
                    let _ = link.flush(connection);
                }
            }
            _ => say!(io.stderr, b"UNRECOGNISED COMMAND (IGNORED): ", name),
        }
    }
    // A chunk that held one command and nothing but its line end sends no
    // line end.
    let only_command = commands == 1 && text.iter().all(|&byte| byte == b'\n' || byte == b'\r');
    if only_command {
        text.clear();
    }
    send_data(request, connection, link, &text)
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn options_are_refused_as_the_oracle_refuses_them() {
        let (code, _, err) = run(&["s_client", "-bogus"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "s_client: Unknown option: -bogus\ns_client: Use -help for summary.\n"
            )
        );
        let (code, _, err) = run(&["s_client", "-tls1_2", "-tls1_3"], b"");
        assert_eq!(
            (code, err.as_str()),
            (1, "Cannot supply multiple protocol flags\n")
        );
        let (code, _, err) = run(&["s_client", "-psk", "zz"], b"");
        assert_eq!((code, err.as_str()), (1, "Not a hex number 'zz'\n"));
        let (code, _, err) = run(&["s_client", "-cipher", "BOGUS"], b"");
        assert_eq!(
            (code, err.as_str()),
            (1, "Call to SSL_CONF_cmd(-cipher, BOGUS) failed\n")
        );
    }

    #[test]
    fn the_network_options_are_checked_as_the_oracle_checks_them() {
        for (args, said) in [
            (
                &["-4", "-6"][..],
                "s_client: Can't use both -4 and -6\ns_client: Use -help for summary.\n",
            ),
            (
                &["-unix", "x", "-4"],
                "s_client: Intermixed protocol flags (unix and internet domains)\n",
            ),
            (
                &["-proxy", "127.0.0.1:1"],
                "s_client: -proxy requires use of -connect or target parameter\ns_client: Use -help for summary.\n",
            ),
            (
                &["-serverpref", "-cipher", "BOGUS"],
                "Call to SSL_CONF_cmd(-serverpref, <NULL>) failed\n",
            ),
            (
                &["-named_curve", "P-256"],
                "Call to SSL_CONF_cmd(-named_curve, P-256) failed\n",
            ),
            (
                &["-tls1_2", "-tls1_3", "-psk", "zz"],
                "Cannot supply multiple protocol flags\n",
            ),
            (
                &["-psk", "zz", "-tls1_2", "-tls1_3"],
                "Not a hex number 'zz'\n",
            ),
        ] {
            let mut all = vec!["s_client"];
            all.extend_from_slice(args);
            let (code, _, err) = run(&all, b"");
            assert_eq!((code, err.as_str()), (1, said), "{args:?}");
        }
        let (code, _, err) = run(&["s_client", "-starttls", "SMTP"], b"");
        assert_eq!(code, 1);
        assert!(
            err.starts_with("s_client: Value must be one of:\n\tsmtp\n\tpop3\n"),
            "{err}"
        );
        assert!(err.ends_with("\tsieve\n\tldap\n"), "{err}");
    }
}
