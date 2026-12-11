//! `oxi-ssl s_client` and `oxi-ssl s_server` against every oracle, in both
//! pairings: oxi-ssl's `s_client` against `openssl s_server`, and `openssl
//! s_client` against oxi-ssl's `s_server`.
//!
//! Each case runs three times per oracle: the oracle on both sides, which
//! is the reference, then oxi-ssl in the client's role, then oxi-ssl in
//! the server's. The side oxi-ssl plays must give the oracle's exit code,
//! the same `-brief` lines on stderr (the oracle's error-stack lines
//! dropped, which oxi-ssl does not print) and the same data on stdout; and
//! the two sides' `-keylogfile`s must hold the same lines. Every place
//! where oxi-ssl prints otherwise is in [`DIFFERENCES`] with its rule
//! (docs/research/cli-s-client-server.md), which names the lines it covers
//! (or a whole part only where the part is one value or line), and the
//! test fails when an entry no longer differs in any case it covers.
//!
//! The matrix: every TLS 1.3 group and suite, every TLS 1.2 suite, the
//! ML-DSA, ECDSA, Ed25519 and RSA certificates (RSA keys of two primes and
//! of three), client authentication with
//! the CertificateRequest's lines, ALPN, SNI with `-cert2`, resumption with
//! `-reconnect` and with session files (each binary's resumed by the
//! other's client too, and every file read with both `sess_id`s),
//! pre-shared keys with and without a server certificate, 0-RTT data taken,
//! not allowed, and refused, chains refused under `-verify_return_error`,
//! refused handshakes, a failed connect, a mebibyte each way through
//! `-rev`, the server's full output with and without `-www`, and `-msg`
//! on both sides of TLS 1.3 and TLS 1.2 handshakes, a HelloRetryRequest,
//! resumption, client authentication, and an alert; and the options the
//! TLS library carries for them: keying material export, the record
//! settings, GREASE and the fallback SCSV, a server's second certificate,
//! and its answer to a name it does not know.
//!
//! One process pair runs at a time, each server on a loopback port of its
//! own, taken from outside the ports the system hands out for port 0
//! ([`free_port`]); a client that finds the port not yet open is started
//! again, for up to 30 seconds, and every process is stopped by its PID. A
//! server that finds its port taken, by another program between the port's
//! choice and its bind, says `unable to bind socket`, and the run starts
//! again on another port. The binary is built as in cli_dgst.rs.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use oxi_ssl::tls::Tls12CipherSuite;
use oxi_ssl::x509::{AttributeValue, Name};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, kat, oracles};

/// How long a process may run.
const DEADLINE: Duration = Duration::from_secs(90);
/// How long a client keeps trying a server that is not listening yet.
const START: Duration = Duration::from_secs(30);
/// The pre-shared key of the PSK cases.
const PSK: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

/// Where oxi-ssl prints otherwise than the oracle.
#[derive(Clone, Copy, Debug)]
struct Difference {
    /// The case's name, a prefix ending in `*`, or [`UNPINNED`].
    case: &'static str,
    /// The side oxi-ssl plays.
    role: Role,
    part: Part,
    /// The lines of the part that differ, or `None` for all of it: a part
    /// that is one value or line, or the stream of one case whose rule
    /// changes most of it.
    lines: Option<&'static [Mask]>,
    /// The oracles that print otherwise: all, or those before a release.
    oracles: Oracles,
    /// Whether every run differs. A difference that turns on which of two
    /// events comes first may not, and an entry for one is not reported
    /// unused.
    always: bool,
    rule: &'static str,
}

/// Lines a [`Difference`] covers.
#[derive(Clone, Copy, Debug)]
enum Mask {
    /// The lines that start with this.
    Line(&'static str),
    /// The lines from one that starts with the first text up to the next
    /// that starts with one of the others, or the end.
    Block(&'static str, &'static [&'static str]),
}

/// The oracles a [`Difference`] shows against.
#[derive(Clone, Copy, Debug)]
enum Oracles {
    All,
    /// Those before this major and minor release.
    Before(u32, u32),
}

/// A difference with every oracle in every run.
const fn differs(
    case: &'static str,
    role: Role,
    part: Part,
    lines: Option<&'static [Mask]>,
    rule: &'static str,
) -> Difference {
    Difference {
        case,
        role,
        part,
        lines,
        oracles: Oracles::All,
        always: true,
        rule,
    }
}

const DIFFERENCES: &[Difference] = &[
    Difference {
        always: false,
        ..differs(
            "client-auth/missing",
            Role::Client,
            Part::Code,
            None,
            ALERT_AFTER_EOF,
        )
    },
    Difference {
        always: false,
        ..differs(
            "client-auth/missing",
            Role::Client,
            Part::Stderr,
            Some(&[Mask::Line("DONE")]),
            ALERT_AFTER_EOF,
        )
    },
    Difference {
        oracles: Oracles::Before(4, 1),
        ..differs(
            "tls12/DHE-PSK-AES128-CCM8",
            Role::Client,
            Part::Code,
            None,
            SMALL_DH,
        )
    },
    Difference {
        oracles: Oracles::Before(4, 1),
        ..differs(
            "tls12/DHE-PSK-AES256-CCM8",
            Role::Client,
            Part::Code,
            None,
            SMALL_DH,
        )
    },
    differs(UNPINNED, Role::Client, Part::Suite, None, SUITE_ORDER),
    differs("full-*", Role::Client, Part::Bytes, None, HANDSHAKE_BYTES),
    differs(
        "refused-full/*",
        Role::Client,
        Part::Bytes,
        None,
        HANDSHAKE_BYTES,
    ),
    differs("staple*", Role::Client, Part::Bytes, None, HANDSHAKE_BYTES),
    differs(
        "staple*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Block("-----BEGIN SSL SESSION PARAMETERS-----", &["-----END "]),
            Mask::Line("-----END SSL SESSION PARAMETERS-----"),
        ]),
        SERVER_SESSION,
    ),
    differs(
        "staple*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Line("Shared Signature Algorithms:"),
            Mask::Line("Shared groups:"),
        ]),
        SHARED_LISTS,
    ),
    differs("early/*", Role::Client, Part::Bytes, None, HANDSHAKE_BYTES),
    differs(
        "sess-in/*",
        Role::Client,
        Part::Bytes,
        None,
        HANDSHAKE_BYTES,
    ),
    differs(
        "early-full/*",
        Role::Client,
        Part::Bytes,
        None,
        HANDSHAKE_BYTES,
    ),
    differs(
        "not-tls/*",
        Role::Client,
        Part::Bytes,
        None,
        HANDSHAKE_BYTES,
    ),
    differs(
        "not-tls/oversized-header-to-client",
        Role::Client,
        Part::Answer,
        Some(&[Mask::Line("sent [15030")]),
        ALERT_VERSION,
    ),
    differs(
        "not-tls/clear-alert-after-server-hello-to-client",
        Role::Client,
        Part::Answer,
        Some(&[Mask::Line("sent [")]),
        PROTECTED_ALERT,
    ),
    differs(
        "not-tls/after-handshake-*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Block("-----BEGIN SSL SESSION PARAMETERS-----", &["-----END "]),
            Mask::Line("-----END SSL SESSION PARAMETERS-----"),
        ]),
        SERVER_SESSION,
    ),
    differs(
        "full-*",
        Role::Client,
        Part::Page,
        Some(&[Mask::Block(
            "Ciphers common between both SSL end points:",
            &["---"],
        )]),
        PAGE,
    ),
    differs(
        "full-client-auth-*",
        Role::Client,
        Part::Stdout,
        Some(&[Mask::Line("Shared Requested Signature Algorithms:")]),
        SHARED_REQUESTED,
    ),
    differs(
        "full-*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Line("    Session-ID:"),
            Mask::Line("    Master-Key:"),
            Mask::Line("    Resumption PSK:"),
        ]),
        SERVER_SESSION,
    ),
    differs(
        "server-output-*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Block("-----BEGIN SSL SESSION PARAMETERS-----", &["-----END "]),
            Mask::Line("-----END SSL SESSION PARAMETERS-----"),
        ]),
        SERVER_SESSION,
    ),
    differs(
        "server-output-*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Line("Shared Signature Algorithms:"),
            Mask::Line("Shared groups:"),
        ]),
        SHARED_LISTS,
    ),
    differs(
        "keymatexport/*",
        Role::Client,
        Part::Bytes,
        None,
        HANDSHAKE_BYTES,
    ),
    differs(
        "keymatexport/*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Block("-----BEGIN SSL SESSION PARAMETERS-----", &["-----END "]),
            Mask::Line("-----END SSL SESSION PARAMETERS-----"),
        ]),
        SERVER_SESSION,
    ),
    differs(
        "keymatexport/*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Line("Shared Signature Algorithms:"),
            Mask::Line("Shared groups:"),
        ]),
        SHARED_LISTS,
    ),
    differs(
        "keymatexport/empty-label-tls1_3",
        Role::Client,
        Part::Stdout,
        Some(&[Mask::Line("    Keying material:"), Mask::Line("    Error")]),
        EMPTY_LABEL,
    ),
    differs(
        "keymatexport/empty-label-tls1_3",
        Role::Server,
        Part::Stdout,
        Some(&[Mask::Line("    Keying material:"), Mask::Line("    Error")]),
        EMPTY_LABEL,
    ),
    differs(
        "msg/*",
        Role::Client,
        Part::Msg,
        Some(&[Mask::Line(">>> TLS 1.3 Handshake ClientHello")]),
        HANDSHAKE_BYTES,
    ),
    differs(
        "psk-session/sha256-nocert-refused",
        Role::Client,
        Part::Code,
        None,
        KEY_HASH_FIRST,
    ),
    differs(
        "psk-session/sha256-nocert-refused",
        Role::Client,
        Part::Stderr,
        None,
        KEY_HASH_FIRST,
    ),
    differs(
        "psk-session/sha256-nocert-refused",
        Role::Client,
        Part::Stdout,
        None,
        KEY_HASH_FIRST,
    ),
    // The client that resumes prints the tickets that arrive before its
    // stdin ends.
    Difference {
        always: false,
        ..differs(
            "psk-session/sha256-nocert-refused",
            Role::Client,
            Part::Tickets,
            None,
            KEY_HASH_FIRST,
        )
    },
    differs(
        "psk-session/sha256-passed-over",
        Role::Client,
        Part::Stderr,
        None,
        KEY_HASH_FIRST,
    ),
    differs(
        "psk-session/sha256-passed-over",
        Role::Client,
        Part::Stdout,
        None,
        KEY_HASH_FIRST,
    ),
    differs(
        "psk-session/sha256-passed-over",
        Role::Client,
        Part::Tickets,
        None,
        KEY_HASH_FIRST,
    ),
    differs(
        "counters/*",
        Role::Server,
        Part::Stdout,
        Some(SESSION_LINES),
        SERVER_SESSION,
    ),
    differs(
        "counters/*",
        Role::Server,
        Part::Stdout,
        Some(SHARED_LINES),
        SHARED_LISTS,
    ),
    differs(
        "msg/13*",
        Role::Server,
        Part::Msg,
        Some(&[
            Mask::Line(">>> TLS 1.2 RecordHeader"),
            Mask::Line(">>> TLS 1.2 InnerContent"),
        ]),
        COALESCED,
    ),
    differs(
        "msg/13-client-auth",
        Role::Client,
        Part::Msg,
        Some(&[
            Mask::Line(">>> TLS 1.2 RecordHeader"),
            Mask::Line(">>> TLS 1.2 InnerContent"),
        ]),
        COALESCED,
    ),
    differs(
        "msg/13-alert",
        Role::Client,
        Part::Msg,
        Some(&[Mask::Line(">>> TLS 1.2 InnerContent")]),
        PROTECTED_ALERT,
    ),
    differs(
        "msg/13-resumed",
        Role::Server,
        Part::Msg,
        Some(&[Mask::Line(">>> TLS 1.3 Handshake NewSessionTicket")]),
        TICKET_FORMAT,
    ),
    differs(
        "msg/12*",
        Role::Server,
        Part::Msg,
        Some(&[Mask::Line(">>> TLS 1.2 Handshake NewSessionTicket")]),
        TICKET_FORMAT,
    ),
    // A resuming client's ClientHello carries the library's ticket.
    differs(
        "msg/13-resumed",
        Role::Server,
        Part::Msg,
        Some(&[Mask::Line("<<< TLS 1.3 Handshake ClientHello")]),
        TICKET_FORMAT,
    ),
    differs(
        "msg/12-resumed",
        Role::Server,
        Part::Msg,
        Some(&[Mask::Line("<<< TLS 1.3 Handshake ClientHello")]),
        TICKET_FORMAT,
    ),
    differs(
        "msg/13-client-auth",
        Role::Server,
        Part::Msg,
        Some(&[Mask::Line(">>> TLS 1.3 Handshake CertificateRequest")]),
        CERTIFICATE_REQUEST,
    ),
    differs(
        "msg/12-client-auth",
        Role::Server,
        Part::Msg,
        Some(&[Mask::Line(">>> TLS 1.2 Handshake CertificateRequest")]),
        CERTIFICATE_REQUEST,
    ),
    // The stores, CRL downloads, CA names and extended certificates run
    // full output on both sides, to show the chain sent and the client's
    // offer.
    differs("stores/*", Role::Client, Part::Bytes, None, HANDSHAKE_BYTES),
    differs("crl/*", Role::Client, Part::Bytes, None, HANDSHAKE_BYTES),
    differs(
        "request-ca/*",
        Role::Client,
        Part::Bytes,
        None,
        HANDSHAKE_BYTES,
    ),
    differs("xcert/*", Role::Client, Part::Bytes, None, HANDSHAKE_BYTES),
    differs(
        "stores/client-sends-*",
        Role::Client,
        Part::Stdout,
        Some(&[Mask::Line("Shared Requested Signature Algorithms:")]),
        SHARED_REQUESTED,
    ),
    differs(
        "crl/server-*",
        Role::Client,
        Part::Stdout,
        Some(&[Mask::Line("Shared Requested Signature Algorithms:")]),
        SHARED_REQUESTED,
    ),
    differs(
        "stores/*",
        Role::Server,
        Part::Stdout,
        Some(SESSION_LINES),
        SERVER_SESSION,
    ),
    differs(
        "crl/*",
        Role::Server,
        Part::Stdout,
        Some(SESSION_LINES),
        SERVER_SESSION,
    ),
    differs(
        "request-ca/*",
        Role::Server,
        Part::Stdout,
        Some(SESSION_LINES),
        SERVER_SESSION,
    ),
    differs(
        "xcert/*",
        Role::Server,
        Part::Stdout,
        Some(SESSION_LINES),
        SERVER_SESSION,
    ),
    differs(
        "stores/*",
        Role::Server,
        Part::Stdout,
        Some(SHARED_LINES),
        SHARED_LISTS,
    ),
    differs(
        "crl/*",
        Role::Server,
        Part::Stdout,
        Some(SHARED_LINES),
        SHARED_LISTS,
    ),
    differs(
        "request-ca/*",
        Role::Server,
        Part::Stdout,
        Some(SHARED_LINES),
        SHARED_LISTS,
    ),
    differs(
        "xcert/*",
        Role::Server,
        Part::Stdout,
        Some(SHARED_LINES),
        SHARED_LISTS,
    ),
    differs(
        "cache/no-cache-tls1_2-no-ticket",
        Role::Client,
        Part::Stdout,
        Some(&[Mask::Line("    Master-Key:")]),
        UNSAVED_MASTER_KEY,
    ),
    // The session lines: the library's ClientHello is another size, and
    // the server's full output prints no PEM session and its own shared
    // lists.
    differs("cache/*", Role::Client, Part::Bytes, None, HANDSHAKE_BYTES),
    differs(
        "recv-early/*",
        Role::Client,
        Part::Bytes,
        None,
        HANDSHAKE_BYTES,
    ),
    differs(
        "psk-session/*",
        Role::Client,
        Part::Bytes,
        None,
        HANDSHAKE_BYTES,
    ),
    differs(
        "cache/*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Block("-----BEGIN SSL SESSION PARAMETERS-----", &["-----END "]),
            Mask::Line("-----END SSL SESSION PARAMETERS-----"),
        ]),
        SERVER_SESSION,
    ),
    differs(
        "cache/*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Line("Shared Signature Algorithms:"),
            Mask::Line("Shared groups:"),
        ]),
        SHARED_LISTS,
    ),
    differs(
        "psk-session/*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Block("-----BEGIN SSL SESSION PARAMETERS-----", &["-----END "]),
            Mask::Line("-----END SSL SESSION PARAMETERS-----"),
        ]),
        SERVER_SESSION,
    ),
    differs(
        "psk-session/*",
        Role::Server,
        Part::Stdout,
        Some(&[
            Mask::Line("Shared Signature Algorithms:"),
            Mask::Line("Shared groups:"),
        ]),
        SHARED_LISTS,
    ),
    differs(
        "servername/full-*",
        Role::Server,
        Part::Stdout,
        Some(SESSION_LINES),
        SERVER_SESSION,
    ),
    differs(
        "servername/full-*",
        Role::Server,
        Part::Stdout,
        Some(SHARED_LINES),
        SHARED_LISTS,
    ),
    // A TLS 1.2 handshake the server refuses after the client's Finished
    // leaves a session the client cannot resume.
    differs(
        "stores/client-sends-chaincafile-decides-nothing-refused-tls1_2",
        Role::Client,
        Part::Stdout,
        Some(&[Mask::Line("    Master-Key:")]),
        UNSAVED_MASTER_KEY,
    ),
    differs(
        "stores/client-sends-verify-depth-1-tls1_2",
        Role::Client,
        Part::Stdout,
        Some(&[Mask::Line("    Master-Key:")]),
        UNSAVED_MASTER_KEY,
    ),
];
/// The server's PEM session after `ACCEPT`, which oxi-ssl does not print.
const SESSION_LINES: &[Mask] = &[
    Mask::Block("-----BEGIN SSL SESSION PARAMETERS-----", &["-----END "]),
    Mask::Line("-----END SSL SESSION PARAMETERS-----"),
];
/// The lists the server shares with the client's offer.
const SHARED_LINES: &[Mask] = &[
    Mask::Line("Shared Signature Algorithms:"),
    Mask::Line("Shared groups:"),
];
/// A TLS 1.3 server that requires a certificate refuses the client after
/// the client's handshake has ended; the oracle's client reads that alert
/// before the end of stdin, and oxi-ssl's ends first (exit 0, `DONE`).
const ALERT_AFTER_EOF: &str = "stdin's end is read before the server's late alert";
/// At `@SECLEVEL=0`, 3.5.10's server sends 1024-bit DH parameters for a
/// DHE_PSK suite with an ECDSA certificate; the TLS library's client takes
/// FFDHE and MODP groups of 2048 bits or more only (RFC 7919 §3), so it
/// refuses the handshake where 3.5.10's client goes on. 4.1.1 sends 2048
/// bits and agrees.
const SMALL_DH: &str = "the library refuses DH groups under 2048 bits";
/// The cases whose options pin no suite, which `DIFFERENCES` names by this
/// word.
const UNPINNED: &str = "<no -cipher or -ciphersuites>";
/// The TLS library prefers ChaCha20-Poly1305 by default (AES-GCM without
/// AES-NI runs 36 to 49 times slower than OpenSSL's): its client offers it
/// first. Where no option pins the suite, the client's `Ciphersuite:` line
/// names another suite than the oracle's. `s_server` follows the client's
/// order, as the oracle does.
const SUITE_ORDER: &str = "the library prefers ChaCha20-Poly1305";
/// `SSL handshake has read N bytes and written M bytes`: counted record by
/// record as the oracle counts, but the library's ClientHello differs from
/// OpenSSL's (its groups, key shares, schemes and suites).
const HANDSHAKE_BYTES: &str = "the library's ClientHello is another size";
/// A client's alert before the ServerHello: the TLS library writes every
/// record but the first ClientHello under 0x0303 (RFC 9846 §5.1), and the
/// oracle's client writes it under 0x0301, as its ClientHello.
const ALERT_VERSION: &str = "the library's records after the ClientHello carry 0x0303";
/// The `-www` page the server sends describes the client's ClientHello:
/// the suites, schemes and groups the TLS library offers.
const PAGE: &str = "the server's page describes the library's ClientHello";
/// `Shared Requested Signature Algorithms:` is the server's request
/// against the schemes the client signs with, which leaves out the
/// Brainpool, SM2, DSA and SHA-224 schemes the library does not have.
const SHARED_REQUESTED: &str = "the library signs with fewer schemes";
/// The server's own session in the full output: the TLS library keeps the
/// server's session ID and secrets inside, so the session block prints the
/// session ID and TLS 1.3's resumption PSK empty, as the oracle's do before
/// a ticket, and TLS 1.2's master key not at all, and the full output
/// without `-www` prints no PEM session where the oracle's does.
const SERVER_SESSION: &str = "the library keeps the server's session inside";
/// A TLS 1.2 session the server gave no ID and no ticket, or a handshake
/// the server refused after the client's Finished: the oracle's client
/// prints its master key in the summary, and the TLS library hands its
/// client no master secret of a session it cannot resume.
const UNSAVED_MASTER_KEY: &str = "the library keeps an unsaved session's master key inside";
/// The server's full output, `Shared Signature Algorithms:` and `Shared
/// groups:`: the client's offer against what the library signs with and
/// takes, which leaves out the SHA-224, DSA, Brainpool and SM2 schemes and
/// groups OpenSSL keeps.
const SHARED_LISTS: &str = "the library signs with and takes fewer schemes and groups";
/// `-psk_session` with a key of SHA-256 and `-ciphersuites` that puts a
/// SHA-384 suite first: oxi-ssl's client puts the key's suites first, as
/// it puts a ticket's, so a server that follows the client's order takes
/// the key; the oracle's offers the suites in the order given, and a
/// server without a certificate refuses the key, one with a certificate
/// passes it over.
const KEY_HASH_FIRST: &str = "the library's client puts the external key's hash first";
/// `-keymatexport ''` in TLS 1.3: RFC 9846 §7.1 holds an HkdfLabel's label
/// to 7 to 255 bytes, `tls13 ` and at least one more, so the library's
/// exporter refuses an empty label and the commands print `Error` where
/// the keying material goes, as OpenSSL derives it from a 6-byte label.
const EMPTY_LABEL: &str = "the library's TLS 1.3 exporter refuses an empty label";

/// `-msg`: the TLS library seals the TLS 1.3 handshake messages queued
/// under one key into as few records as fit (the server's
/// EncryptedExtensions to Finished, a client's Certificate,
/// CertificateVerify and Finished, a server's tickets), where OpenSSL seals
/// one message per record, so its sender prints fewer record headers and
/// inner types before the same messages; the peer prints the same records
/// either way, which `Part::Mirror` checks byte for byte.
const COALESCED: &str = "the library seals a flight's messages into one record";
/// `-msg`: the library's client writes under its handshake key from the
/// ServerHello on, so its alert refusing the server's certificate is
/// protected and has an inner type; OpenSSL's client has no write key
/// until its second flight and sends that alert in the clear.
const PROTECTED_ALERT: &str = "the library's client protects its alert before its second flight";
/// `-msg`: the library's tickets have their own format and length.
const TICKET_FORMAT: &str = "the library's tickets are another size";
/// `-msg`: the library's server requests a certificate with the schemes it
/// verifies and no CA names, so its CertificateRequest is another size.
const CERTIFICATE_REQUEST: &str = "the library's CertificateRequest is another size";

/// One process pair at a time, across the tests of this file.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Which side oxi-ssl plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    Client,
    Server,
}

/// What a comparison looks at. The `Ciphersuite:` lines of stderr are
/// compared apart from its other lines; the client's stdout, its random
/// fields masked, apart from its handshake byte count, the `-www` page it
/// received, and the tickets it printed, which the oracle prints before or
/// after the page as they arrive; and each session file written, through
/// `sess_id -text`. With `-msg`, its lines leave stdout for two parts of
/// their own: `Msg`, the side oxi-ssl plays against the oracle's in the
/// same role, and `Mirror`, each side's sent lines against what its peer
/// printed receiving them. Against a peer that does not speak TLS,
/// `Answer` is what the side sent that peer and whether it closed the
/// connection, with the byte count a client read in its handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Code,
    Suite,
    Stderr,
    Stdout,
    Bytes,
    Page,
    Tickets,
    Keylog,
    /// Whether the two sides' `-keymatexport` lines agree.
    Exported,
    SessId,
    Msg,
    Mirror,
    Answer,
}

/// The `oxi-ssl` binary, built on first use.
fn oxi_ssl() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .unwrap_or_else(|| panic!("{}: no target folder", env!("CARGO_TARGET_TMPDIR")));
        let exe = std::env::current_exe().unwrap_or_else(|err| panic!("current_exe: {err}"));
        let dir = exe
            .ancestors()
            .find(|dir| dir.parent() == Some(target))
            .unwrap_or_else(|| panic!("{} is not under {}", exe.display(), target.display()));
        let profile = match dir.file_name().and_then(OsStr::to_str) {
            Some("debug") | None => "test",
            Some(other) => other,
        };
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--profile", profile])
            .args(["-p", "oxi-ssl-cli", "--bin", "oxi-ssl"])
            .status_within(oxi_ssl_conformance::BUILD_DEADLINE)
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

/// The fixtures of `scripts/tls-fixtures.sh`.
fn fixture(relative: &str) -> String {
    kat::vectors_dir()
        .join("oracle/4.1.1/tls")
        .join(relative)
        .to_str()
        .expect("utf-8 path")
        .to_string()
}

/// A scratch folder for one test and oracle.
fn scratch(test: &str, oracle: &Oracle) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_s_client_server")
        .join(test)
        .join(format!("{major}.{minor}.{patch}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

fn command(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    command.env("OPENSSL_CONF", "/dev/null").env("LC_ALL", "C");
    command
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

/// A self-signed identity: `-cert` and `-key`.
fn identity(name: &str) -> Vec<String> {
    vec![
        "-cert".into(),
        fixture(&format!("self/{name}.pem")),
        "-key".into(),
        fixture(&format!("self/{name}.key")),
    ]
}

/// Client options that check the server's self-signed `name` certificate.
fn trusting(name: &str) -> Vec<String> {
    vec![
        "-CAfile".into(),
        fixture(&format!("self/{name}.pem")),
        "-verify_return_error".into(),
    ]
}

/// A process stopped by its PID when dropped, with its output read from
/// threads.
struct Process {
    child: Child,
    /// A server's stdin, held open while it runs, as the oracle's server
    /// treats the end of stdin as the end of the connection.
    held: Option<std::process::ChildStdin>,
    printed: Arc<Printed>,
    stdout: Option<thread::JoinHandle<()>>,
    stderr: Option<thread::JoinHandle<Vec<u8>>>,
}

/// A process's stdout so far, and a signal at each piece that arrives.
#[derive(Default)]
struct Printed {
    bytes: Mutex<Vec<u8>>,
    more: Condvar,
}

/// The line that opens each ticket a client prints in its full output.
const TICKET_START: &str = "Post-Handshake New Session Ticket arrived:";

/// What a client's stdin stays open for, up to [`START`]: its session
/// file, and, for a client that prints its tickets, every one of them.
struct Hold {
    file: PathBuf,
    tickets: Option<Tickets>,
}

/// The sign that a client printing its tickets has them all.
enum Tickets {
    /// oxi-ssl's client writes its stdout as it prints: it shows this many
    /// tickets after a full handshake, and one after a resumption, all
    /// that both oracles' servers send then (SSL_CTX_set_num_tickets(3)).
    Shown(usize),
    /// The oracle's client keeps its stdout until it exits, so the sign is
    /// the server's: its stdout shows, past `from`, the `data` the client
    /// sent, which a TLS 1.3 server reads only once it has sent its
    /// tickets; the client reads those before the end of its stdin.
    Sent {
        server: Arc<Printed>,
        from: usize,
        data: String,
    },
}

impl Hold {
    /// Returns once the file exists and the tickets are in, or at the
    /// deadline. Each piece of the watched stdout wakes this at once; the
    /// file, of which nothing signals, is looked at again every 20 ms.
    fn wait(&self, printed: &Printed) {
        let start = Instant::now();
        let watched = match &self.tickets {
            Some(Tickets::Sent { server, .. }) => server,
            _ => printed,
        };
        let Ok(mut bytes) = watched.bytes.lock() else {
            return;
        };
        loop {
            let all_in = match &self.tickets {
                None => true,
                Some(Tickets::Shown(tickets)) => {
                    let text = String::from_utf8_lossy(&bytes);
                    let reused = text.lines().any(|line| line.starts_with("Reused, "));
                    let owed = if reused { (*tickets).min(1) } else { *tickets };
                    text.matches(TICKET_START).count() >= owed
                }
                Some(Tickets::Sent { from, data, .. }) => bytes
                    .get(*from..)
                    .is_some_and(|new| String::from_utf8_lossy(new).contains(data.as_str())),
            };
            let left = START.saturating_sub(start.elapsed());
            if (all_in && self.file.exists()) || left.is_zero() {
                return;
            }
            match watched
                .more
                .wait_timeout(bytes, left.min(Duration::from_millis(20)))
            {
                Ok((guard, _)) => bytes = guard,
                Err(_) => return,
            }
        }
    }
}

impl Process {
    /// A server, whose stdin stays open until it is finished.
    fn server(mut command: Command) -> Self {
        let mut process = Self::spawn(command.stdin(Stdio::piped()), None);
        process.held = process.child.stdin.take();
        process
    }

    /// A client, fed `stdin` and then its end, which `hold` puts off.
    fn client(command: &mut Command, stdin: Vec<u8>, hold: Option<Hold>) -> Self {
        let Some(hold) = hold else {
            return Self::spawn(command, Some(stdin));
        };
        let mut process = Self::spawn(command.stdin(Stdio::piped()), None);
        let printed = Arc::clone(&process.printed);
        if let Some(mut input) = process.child.stdin.take() {
            thread::spawn(move || {
                let _ = input.write_all(&stdin);
                hold.wait(&printed);
            });
        }
        process
    }

    fn spawn(command: &mut Command, stdin: Option<Vec<u8>>) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("process starts");
        if let Some(stdin) = stdin {
            let mut input = child.stdin.take().expect("stdin");
            thread::spawn(move || {
                let _ = input.write_all(&stdin);
            });
        }
        let mut out = child.stdout.take().expect("stdout");
        let mut err = child.stderr.take().expect("stderr");
        let printed = Arc::new(Printed::default());
        let sink = Arc::clone(&printed);
        Self {
            child,
            held: None,
            printed,
            stdout: Some(thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                loop {
                    match out.read(&mut chunk) {
                        Ok(0) => return,
                        Ok(read) => {
                            if let Ok(mut bytes) = sink.bytes.lock() {
                                bytes.extend_from_slice(&chunk[..read]);
                            }
                            sink.more.notify_all();
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => return,
                    }
                }
            })),
            stderr: Some(thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = err.read_to_end(&mut bytes);
                bytes
            })),
        }
    }

    /// Whether the process has exited.
    fn exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    /// Waits for the process to exit, up to the deadline, then stops it,
    /// and returns its exit code (-1 when stopped) and outputs.
    fn finish(mut self) -> (i32, Vec<u8>, Vec<u8>) {
        drop(self.held.take());
        let start = Instant::now();
        let code = loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                break status.code().unwrap_or(-1);
            }
            if start.elapsed() > DEADLINE {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break -1;
            }
            thread::sleep(Duration::from_millis(10));
        };
        if let Some(reader) = self.stdout.take() {
            let _ = reader.join();
        }
        let out = self
            .printed
            .bytes
            .lock()
            .map(|mut bytes| std::mem::take(&mut *bytes))
            .unwrap_or_default();
        let err = self
            .stderr
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        (code, out, err)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// The first of the loopback ports [`free_port`] hands out, and how many:
/// below the ranges Linux (32768 up), macOS and Windows (49152 up) take
/// ports from for a socket bound to port 0 or an outgoing connection.
const PORTS_FROM: u16 = 20_000;
const PORTS_COUNT: u16 = 12_000;

/// A loopback port for one run, and the lock that keeps it this run's
/// until it is dropped.
struct Port {
    number: u16,
    _lock: fs::File,
}

/// A loopback port no socket holds, for a server to bind. A port the
/// system hands out for port 0 could go to another test's server, or
/// another program's, between its choice and this one's bind, and this
/// one's client then talks to that server; so the port comes from outside
/// those ranges, where only a program that names its port binds. This
/// process takes them in turn, from a place drawn for each process, and
/// passes over one some socket holds, or whose file in the shared temporary
/// folder another run of these tests has locked: two runs side by side, in
/// two worktrees, could otherwise take one port, and the client of one
/// then use up the other's `-naccept`.
fn free_port() -> Port {
    let locks = std::env::temp_dir().join("oxi-ssl-cli_s_client_server-ports");
    fs::create_dir_all(&locks).unwrap_or_else(|err| panic!("{}: {err}", locks.display()));
    static NEXT: AtomicU32 = AtomicU32::new(u32::MAX);
    let start = {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.subsec_nanos());
        std::process::id().wrapping_mul(7919).wrapping_add(nanos)
    };
    let _ = NEXT.compare_exchange(
        u32::MAX,
        start % u32::from(PORTS_COUNT),
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
    for _ in 0..PORTS_COUNT {
        let turn = NEXT.fetch_add(1, Ordering::Relaxed);
        let offset = u16::try_from(turn % u32::from(PORTS_COUNT)).unwrap_or(0);
        let port = PORTS_FROM + offset;
        let Ok(lock) = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(locks.join(port.to_string()))
        else {
            continue;
        };
        if lock.try_lock().is_ok() && TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Port {
                number: port,
                _lock: lock,
            };
        }
    }
    panic!("no free loopback port from {PORTS_FROM} on");
}

/// One client run of a case: its options, its stdin, a file whose
/// appearance in the case's folder ends its stdin, for a client that must
/// stay connected until it has saved its session, how many tickets it
/// prints before then, and whether the oracle plays this client in every
/// run, so that a session file one binary writes is read by the other.
#[derive(Clone, Debug)]
struct Client {
    args: Vec<String>,
    stdin: Vec<u8>,
    hold_until: Option<&'static str>,
    tickets: usize,
    swapped: bool,
    /// A session file made, as the client starts, from one an earlier
    /// client wrote.
    edit: Option<Edit>,
}

impl Client {
    fn new(args: Vec<String>, hold_until: Option<&'static str>) -> Self {
        Self {
            args,
            stdin: PING.to_vec(),
            hold_until,
            tickets: 0,
            swapped: false,
            edit: None,
        }
    }

    /// The client stays, too, until it has the `tickets` tickets its
    /// server sends after a full handshake, which its full output prints:
    /// a TLS 1.3 server sends them one after another, and the session file
    /// is written at the first.
    fn printing(mut self, tickets: usize) -> Self {
        self.tickets = tickets;
        self
    }
}

/// A session file `to`, made from `from` with the number field under the
/// context tag `tag` set to `value`.
#[derive(Clone, Copy, Debug)]
struct Edit {
    from: &'static str,
    to: &'static str,
    tag: u32,
    value: u64,
}

impl Edit {
    /// Writes `to` in `dir`, the fields in their tags' order, or says why
    /// `from` could not be read.
    fn apply(self, dir: &Path) -> std::io::Result<()> {
        use oxi_ssl::asn1::{Class, Reader, Writer};
        let pem = fs::read(dir.join(self.from))?;
        let block = oxi_ssl::pem::decode(&pem).expect("PEM");
        let mut outer = Reader::new(block.contents());
        let mut fields = outer.read_sequence().expect("a session");
        let mut elements = Vec::new();
        while !fields.is_empty() {
            elements.push(fields.read_element().expect("a field"));
        }
        let mut w = Writer::new();
        w.sequence(|w| {
            let mut placed = false;
            for element in &elements {
                let tag = element.tag();
                let number = (tag.class() == Class::ContextSpecific).then(|| tag.number());
                if !placed && number.is_some_and(|number| number >= self.tag) {
                    w.explicit(self.tag, |w| w.write(&self.value));
                    placed = true;
                    if number == Some(self.tag) {
                        continue;
                    }
                }
                w.element(tag, element.contents());
            }
            if !placed {
                w.explicit(self.tag, |w| w.write(&self.value));
            }
        });
        let pem = oxi_ssl::pem::encode("SSL SESSION PARAMETERS", &w.into_vec());
        fs::write(dir.join(self.to), pem.as_bytes())
            .unwrap_or_else(|err| panic!("{}: {err}", self.to));
        Ok(())
    }
}

/// One case: the server's options, and each client run against it in
/// turn.
#[derive(Clone, Debug)]
struct Case {
    name: String,
    server: Vec<String>,
    clients: Vec<Client>,
    /// Whether oxi-ssl plays the client too, or only the server, for a
    /// case whose client options oxi-ssl leaves pending.
    both: bool,
    /// Whether the server runs at all: a failed connect has none.
    listening: bool,
}

impl Case {
    fn new(name: &str, server: Vec<String>, client: Vec<String>, stdin: &[u8]) -> Self {
        Self {
            name: name.to_string(),
            server,
            clients: vec![Client {
                args: client,
                stdin: stdin.to_vec(),
                hold_until: None,
                tickets: 0,
                swapped: false,
                edit: None,
            }],
            both: true,
            listening: true,
        }
    }
}

/// What one run of a case gave.
#[derive(Clone, Debug, Default)]
struct Run {
    client_codes: Vec<i32>,
    client_out: Vec<u8>,
    client_err: String,
    server_code: i32,
    server_out: Vec<u8>,
    server_err: String,
    client_keylog: Vec<String>,
    server_keylog: Vec<String>,
    /// A copy of each session file a client wrote.
    sessions: Vec<PathBuf>,
    /// What the side sent a peer that does not speak TLS.
    answer: String,
}

/// The lines of a key log, without comments, sorted.
fn keylog(path: &Path) -> Vec<String> {
    let mut lines: Vec<String> = fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(str::to_string)
        .collect();
    lines.sort();
    lines
}

/// The lines of `ours` and `oracle` that differ, by a longest common
/// subsequence: `+` for ours alone, `-` for the oracle's alone.
fn diff(ours: &str, oracle: &str) -> String {
    let a: Vec<&str> = ours.lines().collect();
    let b: Vec<&str> = oracle.lines().collect();
    let mut table = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            table[i][j] = if a[i] == b[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = String::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < b.len() && (i == a.len() || table[i][j + 1] >= table[i + 1][j]) {
            out.push_str(&format!(
                "    - {}\n",
                b[j].chars().take(160).collect::<String>()
            ));
            j += 1;
        } else {
            out.push_str(&format!(
                "    + {}\n",
                a[i].chars().take(160).collect::<String>()
            ));
            i += 1;
        }
    }
    out
}

/// The labels of key log lines, sorted.
fn labels(lines: &[String]) -> Vec<String> {
    let mut labels: Vec<String> = lines
        .iter()
        .filter_map(|line| line.split(' ').next().map(str::to_string))
        .collect();
    labels.sort();
    labels
}

/// Text without the oracle's error-stack lines.
fn readable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|line| {
            let mut parts = line.splitn(3, ':');
            let thread = parts.next().unwrap_or_default();
            !(parts.next() == Some("error")
                && !thread.is_empty()
                && thread.chars().all(|c| c.is_ascii_hexdigit()))
        })
        .map(|line| format!("{line}\n"))
        .collect()
}

/// What both oracles' `s_server` and oxi-ssl's say on stderr when the
/// port is taken.
const BIND_FAILED: &str = "unable to bind socket";
/// What both oracles' `s_server` say when another socket, bound to the
/// port beside theirs, listens on it first: the check that the port is
/// held can do so as the server starts.
const LISTEN_FAILED: &str = "unable to listen socket";

/// How many times a case runs on a fresh port when its server finds the
/// port taken.
const PORTS: usize = 5;

/// Runs `case` with `server` and `client` as the binaries, and `oracle`
/// for the clients that are always the oracle's, on a port of its own: a
/// server that finds its port taken gets another.
fn run(case: &Case, server: &Path, client: &Path, oracle: &Path, dir: &Path, tag: &str) -> Run {
    for _ in 1..PORTS {
        let (result, taken) = run_on_a_port(case, server, client, oracle, dir, tag);
        if !taken {
            return result;
        }
        eprintln!(
            "  {} {tag}: the port was taken; again on another",
            case.name
        );
    }
    run_on_a_port(case, server, client, oracle, dir, tag).0
}

/// One run of `case`, and whether its server found the port taken.
fn run_on_a_port(
    case: &Case,
    server: &Path,
    client: &Path,
    oracle: &Path,
    dir: &Path,
    tag: &str,
) -> (Run, bool) {
    let held = case.listening.then(free_port);
    let port = held.as_ref().map_or(1, |held| held.number);
    // The names are the same in every run, as the `-www` page shows them.
    let server_log = dir.join(format!("{}.server.keylog", case.name.replace('/', "_")));
    let client_log = dir.join(format!("{}.client.keylog", case.name.replace('/', "_")));
    let _ = fs::remove_file(&server_log);
    let _ = fs::remove_file(&client_log);
    let mut server_process = case.listening.then(|| {
        let mut command = command(server);
        command
            .current_dir(dir)
            .args(["s_server", "-accept", &format!("127.0.0.1:{port}")])
            .args(["-naccept", &case.clients.len().to_string()])
            .arg("-keylogfile")
            .arg(&server_log)
            .args(&case.server);
        Process::server(command)
    });
    // The client starts once the port is held: by this case's server, or,
    // when that server finds the port taken, by the other server, which
    // the run then leaves for another port. A client started before
    // could reach a server that held the port for a moment and left it.
    // The check binds the port itself, so a server can find it taken by
    // the check, at its bind or its listen, and the run moves on too.
    if let Some(process) = server_process.as_mut() {
        let start = Instant::now();
        while TcpListener::bind(("127.0.0.1", port)).is_ok()
            && !process.exited()
            && start.elapsed() < START
        {
            thread::sleep(Duration::from_millis(10));
        }
    }
    let mut result = Run::default();
    let mut unedited = None;
    for client_run in &case.clients {
        let (args, stdin) = (&client_run.args, &client_run.stdin);
        let sess_out = args
            .iter()
            .position(|arg| arg == "-sess_out")
            .and_then(|at| args.get(at + 1));
        for file in client_run
            .hold_until
            .into_iter()
            .chain(sess_out.map(String::as_str))
        {
            let _ = fs::remove_file(dir.join(file));
        }
        if let Some(edit) = client_run.edit
            && let Err(err) = edit.apply(dir)
        {
            // The client before wrote no session, as one does whose server
            // found the port taken and ended: that run moves to another
            // port below. Any other run fails.
            let ended = server_process.as_mut().is_some_and(Process::exited);
            assert!(ended, "{}: {err}", edit.from);
            unedited = Some(format!("{}: {err}", edit.from));
            break;
        }
        let client = if client_run.swapped { oracle } else { client };
        let start = Instant::now();
        let (code, out, err) = loop {
            let mut command = command(client);
            command
                .current_dir(dir)
                .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
                .arg("-keylogfile")
                .arg(&client_log)
                .args(args);
            let hold = client_run.hold_until.map(|file| Hold {
                file: dir.join(file),
                tickets: (client_run.tickets > 0).then(|| match server_process.as_ref() {
                    Some(server) if client == oracle => Tickets::Sent {
                        server: Arc::clone(&server.printed),
                        from: server.printed.bytes.lock().map_or(0, |bytes| bytes.len()),
                        data: String::from_utf8_lossy(stdin)
                            .lines()
                            .next()
                            .unwrap_or_default()
                            .to_string(),
                    },
                    _ => Tickets::Shown(client_run.tickets),
                }),
            });
            let (code, out, err) = Process::client(&mut command, stdin.clone(), hold).finish();
            // Any errno: ECONNREFUSED is 111 on Linux, 61 on macOS, 10061 on Windows.
            let refused = String::from_utf8_lossy(&err).contains("connect:errno=");
            let server_ended = server_process.as_mut().is_some_and(Process::exited);
            if case.listening && refused && !server_ended && start.elapsed() < START {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            break (code, out, err);
        };
        result.client_codes.push(code);
        result.client_out.extend(out);
        result.client_err.push_str(&readable(&err));
        if let Some(file) = sess_out {
            let copy = dir.join(format!(
                "{}.{tag}.{}.session.pem",
                case.name.replace('/', "_"),
                result.client_codes.len()
            ));
            if fs::copy(dir.join(file), &copy).is_ok() {
                result.sessions.push(copy);
            }
        }
    }
    let mut taken = false;
    if let Some(process) = server_process {
        let (code, out, err) = process.finish();
        let err = String::from_utf8_lossy(&err);
        taken = err.contains(BIND_FAILED) || err.contains(LISTEN_FAILED);
        result.server_code = code;
        result.server_out = out;
        result.server_err = readable(err.as_bytes());
    }
    if let Some(err) = unedited {
        assert!(taken, "{err}");
    }
    result.client_keylog = keylog(&client_log);
    result.server_keylog = keylog(&server_log);
    (result, taken)
}

/// A difference found, for the report.
#[derive(Debug)]
struct Found {
    case: Case,
    role: Role,
    part: Part,
    detail: String,
}

impl Difference {
    /// Whether this covers `case`'s `part` with oxi-ssl in `role`, against
    /// `oracle`.
    fn covers(&self, case: &Case, role: Role, part: Part, oracle: &Oracle) -> bool {
        self.role == role && self.part == part && self.shows(oracle) && self.names(case)
    }

    /// Whether this shows against `oracle`.
    fn shows(&self, oracle: &Oracle) -> bool {
        match self.oracles {
            Oracles::All => true,
            Oracles::Before(major, minor) => !oracle.at_least(major, minor),
        }
    }

    /// Whether this names `case`.
    fn names(&self, case: &Case) -> bool {
        match self.case.strip_suffix('*') {
            _ if self.case == UNPINNED => !case.pins_suite(),
            Some(prefix) => case.name.starts_with(prefix),
            None => self.case == case.name,
        }
    }

    /// `text` without the lines this covers, and those lines.
    fn split(&self, text: &str) -> (String, String) {
        let Some(masks) = self.lines else {
            return (String::new(), text.to_string());
        };
        let (mut kept, mut covered) = (String::new(), String::new());
        let mut block: Option<&[&str]> = None;
        for line in text.lines() {
            if block.is_some_and(|ends| ends.iter().any(|end| line.starts_with(end))) {
                block = None;
            }
            for mask in masks {
                match *mask {
                    Mask::Block(first, ends) if block.is_none() && line.starts_with(first) => {
                        block = Some(ends);
                    }
                    _ => {}
                }
            }
            let line_mask = masks
                .iter()
                .any(|mask| matches!(*mask, Mask::Line(start) if line.starts_with(start)));
            let into = if block.is_some() || line_mask {
                &mut covered
            } else {
                &mut kept
            };
            into.push_str(line);
            into.push('\n');
        }
        (kept, covered)
    }
}

impl Case {
    /// Whether the server prints `-msg` lines, and its clients do.
    fn shows_msg(&self) -> bool {
        self.server.iter().any(|arg| arg == "-msg")
    }

    /// Whether an option of either side pins the suite.
    fn pins_suite(&self) -> bool {
        let pins = |args: &[String]| {
            args.iter()
                .any(|arg| arg == "-cipher" || arg == "-ciphersuites")
        };
        pins(&self.server) || self.clients.iter().any(|client| pins(&client.args))
    }
}

/// The `Ciphersuite:` lines of a stream, and its other lines.
fn split_suite(text: &str) -> (String, String) {
    let (suite, rest): (Vec<&str>, Vec<&str>) = text
        .lines()
        .partition(|line| line.starts_with("Ciphersuite: "));
    let join = |lines: Vec<&str>| lines.iter().map(|line| format!("{line}\n")).collect();
    (join(suite), join(rest))
}

/// The client's stdout in four parts, its random values masked (session
/// IDs, secrets, start times, ticket dumps, ports): the
/// `SSL handshake has read` line, the `-www` page it received, the ticket
/// blocks, sorted, and the rest.
///
/// The oracle prints a ticket when it reads one, which may be before, in
/// the middle of, or after the page, and as its two writes go out apart, a
/// ticket's dump may even break a line of the page or the page a line of
/// the dump. So the page starts wherever `HTTP/1.0 200 ok` does and ends
/// at the empty line after its last line, a ticket starts at its
/// `Post-Handshake` line and ends at `read R BLOCK`, and a ticket keeps
/// only its fields.
fn split_stdout(bytes: &[u8]) -> (String, String, String, String) {
    const PAGE_START: &str = "HTTP/1.0 200 ok";
    let (text, _) = split_msg(bytes);
    let (mut own, mut count, mut page) = (Vec::new(), String::new(), String::new());
    let mut tickets = Vec::new();
    let mut ticket: Option<String> = None;
    let (mut in_page, mut page_ended) = (false, false);
    for raw in text.lines() {
        let mut pieces = vec![raw];
        if !in_page && let Some(at) = raw.find(PAGE_START).filter(|&at| at > 0) {
            pieces = vec![&raw[..at], &raw[at..]];
        }
        for piece in pieces {
            let line = mask(piece);
            if line == TICKET_START {
                if !in_page && own.last().map(String::as_str) == Some("---") {
                    own.pop();
                }
                ticket = Some(String::new());
                continue;
            }
            if let Some(block) = ticket.as_mut() {
                let end = line == "read R BLOCK";
                let field = line.starts_with("    ") && line.contains(": ");
                if end || field || !line.starts_with(' ') && line.ends_with(':') {
                    block.push_str(&line);
                    block.push('\n');
                }
                if end {
                    tickets.extend(ticket.take());
                }
                continue;
            }
            if line.starts_with(PAGE_START) {
                in_page = true;
            }
            if in_page {
                page.push_str(&line);
                page.push('\n');
                if page_ended && line.is_empty() {
                    in_page = false;
                }
                page_ended |= line == "</pre></BODY></HTML>";
            } else if line.starts_with("SSL handshake has read ") {
                count.push_str(&line);
                count.push('\n');
            } else {
                own.push(line);
            }
        }
    }
    tickets.sort();
    let own = own.iter().map(|line| format!("{line}\n")).collect();
    (own, count, page, tickets.join("\n"))
}

/// A line with its random value masked: a session ID, a master secret or
/// resumption PSK, a start time, a ticket dump line, a port.
/// Whether `value` is a GREASE value (RFC 8701 §2): `0x?A?A`, both
/// nibbles the same.
fn is_grease(value: u32) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 12 == (value >> 4) & 0x0f
}

/// `text` with the GREASE values a server prints of a `-grease` client's
/// lists, which each connection draws anew, as `<GREASE>`: `0x5A5A` for a
/// suite or a scheme, and `NID 16841466` (2^24 above the code point) for a
/// group.
fn without_grease(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let hex = rest
            .strip_prefix("0x")
            .and_then(|tail| tail.get(..4))
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
            .filter(|&value| is_grease(value));
        if hex.is_some() {
            out.push_str("<GREASE>");
            rest = &rest[6..];
            continue;
        }
        if let Some(tail) = rest.strip_prefix("NID ") {
            let digits = tail.len() - tail.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            if tail[..digits]
                .parse::<u32>()
                .is_ok_and(|nid| nid >> 24 == 1 && is_grease(nid & 0xffff))
            {
                out.push_str("<GREASE>");
                rest = &tail[digits..];
                continue;
            }
        }
        let next = rest.chars().next().map_or(1, char::len_utf8);
        out.push_str(&rest[..next]);
        rest = &rest[next..];
    }
    out
}

fn mask(line: &str) -> String {
    for label in [
        "    Session-ID: ",
        "    Master-Key: ",
        "    Resumption PSK: ",
        "    Start Time: ",
        "    Keying material: ",
    ] {
        if let Some(value) = line.strip_prefix(label)
            && !value.is_empty()
            && value.chars().all(|c| c.is_ascii_hexdigit())
        {
            return format!("{label}<random>");
        }
    }
    // The servername callback's time of the connection.
    if let Some(at) = line
        .strip_prefix("ssl_ech_servername_cb: connection from ")
        .and_then(|rest| rest.find(" at "))
    {
        let keep = "ssl_ech_servername_cb: connection from ".len() + at;
        return format!("{} at <time>", line.get(..keep).unwrap_or(line));
    }
    let dump = line.len() > 10
        && line.starts_with("    ")
        && line
            .get(4..8)
            .is_some_and(|offset| offset.chars().all(|c| c.is_ascii_hexdigit()))
        && line.get(8..11) == Some(" - ");
    if dump {
        return "    <dump>".to_string();
    }
    match line.find("127.0.0.1:") {
        Some(at) => {
            let (head, tail) = line.split_at(at + "127.0.0.1:".len());
            let rest = tail.trim_start_matches(|c: char| c.is_ascii_digit());
            format!("{head}<port>{rest}")
        }
        None => line.to_string(),
    }
}

/// One `-msg` line and its dump.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Block {
    head: String,
    dump: Vec<String>,
}

impl Block {
    fn sent(&self) -> bool {
        self.head.starts_with(">>> ")
    }

    /// The version, the type, the length and the name, when the line names
    /// a version: `TLS 1.3, Handshake [length 05be], ClientHello`.
    fn fields(&self) -> Option<(&str, &str, &str, &str)> {
        let rest = self.head.get(4..)?;
        let (version, rest) = rest.split_once(", ")?;
        let (kind, rest) = rest.split_once(" [length ")?;
        let (length, name) = rest.split_once(']')?;
        Some((
            version,
            kind,
            length,
            name.strip_prefix(", ").unwrap_or(name),
        ))
    }

    fn is_kind(&self, kind: &str) -> bool {
        self.fields().is_some_and(|(_, k, _, _)| k == kind)
    }

    /// Whether a connection starts at `blocks[index]`: the record header of
    /// a client's first ClientHello, 0x0301. A server's alert under 0x0301,
    /// as 3.5.10's answer to a ClientHello it never got, starts none.
    fn starts_connection(blocks: &[Block], index: usize) -> bool {
        blocks.get(index).is_some_and(|block| {
            block.head.ends_with("TLS 1.0, RecordHeader [length 0005]")
                && blocks
                    .get(index + 1)
                    .is_some_and(|next| next.head.ends_with("ClientHello"))
        })
    }

    fn is_close_notify(&self) -> bool {
        self.head.ends_with("], warning close_notify")
    }
}

/// Stdout without its `-msg` lines, and those lines: a line that starts
/// with `>>> ` or `<<< `, and the dump lines after it.
fn split_msg(bytes: &[u8]) -> (String, Vec<Block>) {
    let text = String::from_utf8_lossy(bytes);
    let (mut rest, mut blocks) = (String::new(), Vec::<Block>::new());
    let mut in_block = false;
    for line in text.lines() {
        let dump = line.len() > 4
            && line.starts_with("    ")
            && line[4..].split(' ').all(|byte| {
                byte.len() == 2 && byte.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
            });
        if line.starts_with(">>> ") || line.starts_with("<<< ") {
            blocks.push(Block {
                head: line.to_string(),
                dump: Vec::new(),
            });
            in_block = true;
        } else if in_block && dump {
            if let Some(block) = blocks.last_mut() {
                block.dump.push(line.to_string());
            }
        } else {
            in_block = false;
            rest.push_str(line);
            rest.push('\n');
        }
    }
    (rest, blocks)
}

/// One side's `-msg` lines as the same-role comparison reads them: what it
/// sent, then what it received, each in order, as the two interleave by
/// timing; a line `>>> TLS 1.3 Handshake ClientHello [length 05be]`, its
/// name before its length, so a difference can name a message; without the
/// dumps, whose bytes are random, and which `mirror` compares instead; and
/// without what a side received after its own `close_notify` and before
/// its next connection, which the oracle's client may not stay to read.
fn msg_text(blocks: &[Block]) -> String {
    let (mut sent, mut received) = (String::new(), String::new());
    let mut reading = true;
    for (index, block) in blocks.iter().enumerate() {
        if Block::starts_connection(blocks, index) {
            reading = true;
        }
        let line = match block.fields() {
            Some((version, kind, length, "")) => {
                format!("{} {version} {kind} [length {length}]\n", &block.head[..3])
            }
            Some((version, kind, length, name)) => {
                format!(
                    "{} {version} {kind} {name} [length {length}]\n",
                    &block.head[..3]
                )
            }
            None => format!("{}\n", block.head),
        };
        if block.sent() {
            sent.push_str(&line);
            if block.is_close_notify() {
                reading = false;
            }
        } else if reading {
            received.push_str(&line);
        }
    }
    format!("sent:\n{sent}received:\n{received}")
}

/// What a sender printed sending, as its receiver prints receiving it, as
/// both oracles do: an inner type under TLS 1.3 where the sender's is under
/// TLS 1.2, no TLS 1.2 `change_cipher_spec` (its receiver prints its
/// record header alone), and each message without its version, which each
/// side labels by its own until the version is settled.
fn as_received(sent: &[Block]) -> Vec<Block> {
    sent.iter()
        .filter(|block| !(block.is_kind("ChangeCipherSpec") && block.head.contains("TLS 1.2, ")))
        .map(|block| {
            let head = block.head.replacen(">>> ", "<<< ", 1);
            let head = if block.is_kind("InnerContent") {
                head.replacen("TLS 1.2, InnerContent", "TLS 1.3, InnerContent", 1)
            } else {
                without_message_version(&head)
            };
            Block {
                head,
                dump: block.dump.clone(),
            }
        })
        .collect()
}

/// A message's line without its version.
fn without_message_version(head: &str) -> String {
    for kind in ["Handshake", "Alert", "ChangeCipherSpec"] {
        for version in ["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"] {
            let label = format!("{version}, {kind} [");
            if let Some(at) = head.find(&label) {
                return format!("{}{kind} [{}", &head[..at], &head[at + label.len()..]);
            }
        }
    }
    head.to_string()
}

/// What a receiver printed, as `as_received` reads it: messages without
/// their versions, and without the inner type the oracles print for an
/// alert in the clear read under record protection, which no sender
/// prints.
fn received(blocks: &[Block]) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    for block in blocks.iter().filter(|block| !block.sent()) {
        let clear_alert = out.last().is_some_and(|last| {
            last.is_kind("RecordHeader")
                && last.dump.first().is_some_and(|d| d.starts_with("    15 "))
        });
        if block.is_kind("InnerContent") && clear_alert && block.dump == ["    15"] {
            continue;
        }
        let head = if block.is_kind("InnerContent") || block.is_kind("RecordHeader") {
            block.head.clone()
        } else {
            without_message_version(&block.head)
        };
        out.push(Block {
            head,
            dump: block.dump.clone(),
        });
    }
    out
}

/// One side's blocks, connection by connection.
fn connections(blocks: &[Block]) -> Vec<Vec<Block>> {
    let mut out: Vec<Vec<Block>> = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        if Block::starts_connection(blocks, index) || out.is_empty() {
            out.push(Vec::new());
        }
        if let Some(last) = out.last_mut() {
            last.push(block.clone());
        }
    }
    out
}

/// Whether each side, in each connection, printed receiving the start of
/// what the other printed sending, dumps and all: a side may stop reading
/// before the other stops writing. The mismatches, one line each, or
/// nothing.
fn mirror(run: &Run) -> String {
    let client = connections(&split_msg(&run.client_out).1);
    let server = connections(&split_msg(&run.server_out).1);
    let mut out = String::new();
    if client.len() != server.len() {
        out.push_str(&format!(
            "{} connections by the client's lines, {} by the server's\n",
            client.len(),
            server.len()
        ));
    }
    for (index, (client, server)) in client.iter().zip(&server).enumerate() {
        for (from, to, sender, receiver) in [
            ("client", "server", client, server),
            ("server", "client", server, client),
        ] {
            let sent = as_received(
                &sender
                    .iter()
                    .filter(|b| b.sent())
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            let got = received(receiver);
            let agreed = sent.iter().zip(&got).take_while(|(a, b)| a == b).count();
            if agreed < got.len() {
                out.push_str(&format!(
                    "connection {index}, {from} to {to}: line {agreed} sent {:?}, received {:?}\n",
                    sent.get(agreed).map(|b| &b.head),
                    got.get(agreed).map(|b| &b.head)
                ));
            }
        }
    }
    out
}

/// The counts a test reports: cases run and compared per pairing.
#[derive(Default)]
struct Tally {
    runs: usize,
    compared: BTreeMap<Role, usize>,
    /// What differs outside `DIFFERENCES`.
    found: Vec<Found>,
    /// Each `DIFFERENCES` entry, by index, and the cases where it differed.
    used: BTreeSet<(usize, String)>,
    handshakes: BTreeMap<Role, usize>,
    /// The cases run, for the entries of `DIFFERENCES` none of them used.
    cases: Vec<Case>,
    /// Session files read with both binaries' `sess_id`.
    sessions: usize,
}

/// Which run a comparison is of: the case, the side oxi-ssl plays, and the
/// oracle.
#[derive(Clone, Copy)]
struct Pairing<'a> {
    case: &'a Case,
    role: Role,
    oracle: &'a Oracle,
}

impl Tally {
    /// Compares one part of a run, `ours` against the oracle's, without
    /// the lines named by the entries of `DIFFERENCES` that cover it, and
    /// notes each entry whose lines differ.
    fn check(&mut self, pairing: Pairing<'_>, part: Part, ours: &str, theirs: &str) {
        let Pairing { case, role, oracle } = pairing;
        let (mut ours, mut theirs) = (without_grease(ours), without_grease(theirs));
        for (index, entry) in DIFFERENCES.iter().enumerate() {
            if !entry.covers(case, role, part, oracle) {
                continue;
            }
            let (ours_kept, ours_covered) = entry.split(&ours);
            let (theirs_kept, theirs_covered) = entry.split(&theirs);
            if ours_covered != theirs_covered {
                self.used.insert((index, case.name.clone()));
            }
            (ours, theirs) = (ours_kept, theirs_kept);
        }
        if ours != theirs {
            let detail = if ours.len() + theirs.len() < 1 << 16 {
                diff(&ours, &theirs)
            } else {
                format!("{} bytes vs {} bytes", ours.len(), theirs.len())
            };
            self.found.push(Found {
                case: case.clone(),
                role,
                part,
                detail,
            });
        }
    }

    fn compare(&mut self, case: &Case, role: Role, oracle: &Oracle, reference: &Run, ours: &Run) {
        *self.compared.entry(role).or_default() += 1;
        let pairing = Pairing { case, role, oracle };
        match role {
            Role::Client => {
                self.check(
                    pairing,
                    Part::Code,
                    &format!("{:?}\n", ours.client_codes),
                    &format!("{:?}\n", reference.client_codes),
                );
                let (ours_suite, ours_err) = split_suite(&ours.client_err);
                let (oracle_suite, oracle_err) = split_suite(&reference.client_err);
                self.check(pairing, Part::Suite, &ours_suite, &oracle_suite);
                self.check(pairing, Part::Stderr, &ours_err, &oracle_err);
                let (ours_own, ours_count, ours_page, ours_tickets) =
                    split_stdout(&ours.client_out);
                let (oracle_own, oracle_count, oracle_page, oracle_tickets) =
                    split_stdout(&reference.client_out);
                self.check(pairing, Part::Stdout, &ours_own, &oracle_own);
                self.check(pairing, Part::Bytes, &ours_count, &oracle_count);
                self.check(pairing, Part::Page, &ours_page, &oracle_page);
                self.check(pairing, Part::Tickets, &ours_tickets, &oracle_tickets);
            }
            Role::Server => {
                self.check(
                    pairing,
                    Part::Code,
                    &format!("{}\n", ours.server_code),
                    &format!("{}\n", reference.server_code),
                );
                let (ours_suite, ours_err) = split_suite(&ours.server_err);
                let (oracle_suite, oracle_err) = split_suite(&reference.server_err);
                self.check(pairing, Part::Suite, &ours_suite, &oracle_suite);
                self.check(pairing, Part::Stderr, &ours_err, &oracle_err);
                let masked = |bytes: &[u8]| -> String {
                    split_msg(bytes)
                        .0
                        .lines()
                        .map(|line| mask(line) + "\n")
                        .collect()
                };
                self.check(
                    pairing,
                    Part::Stdout,
                    &masked(&ours.server_out),
                    &masked(&reference.server_out),
                );
            }
        }
        // The two sides log the same lines, or, where the oracle's sides
        // log different ones too (a handshake one side ended early, or an
        // RSA key exchange, whose client alone logs `RSA`), the same labels
        // as the oracle's on each side. What is compared is the mismatch,
        // empty when there is none.
        let same = if ours.client_keylog == ours.server_keylog {
            true
        } else if reference.client_keylog == reference.server_keylog {
            false
        } else {
            labels(&ours.client_keylog) == labels(&reference.client_keylog)
                && labels(&ours.server_keylog) == labels(&reference.server_keylog)
        };
        let mismatch = if same {
            String::new()
        } else {
            format!(
                "client {:?}, server {:?}; oracle's client {:?}, server {:?}\n",
                labels(&ours.client_keylog),
                labels(&ours.server_keylog),
                labels(&reference.client_keylog),
                labels(&reference.server_keylog)
            )
        };
        self.check(pairing, Part::Keylog, &mismatch, "");
        // The two sides export the same keying material, which `mask`
        // hides from the other parts, as it differs from run to run.
        let exported = |bytes: &[u8]| -> Vec<String> {
            readable(bytes)
                .lines()
                .filter(|line| line.starts_with("    Keying material: "))
                .map(str::to_string)
                .collect()
        };
        let (client, server) = (exported(&ours.client_out), exported(&ours.server_out));
        let mismatch = if client.is_empty() || server.is_empty() || client == server {
            String::new()
        } else {
            format!("client {client:?}, server {server:?}\n")
        };
        self.check(pairing, Part::Exported, &mismatch, "");
        if case.shows_msg() {
            let side = |run: &Run| match role {
                Role::Client => msg_text(&split_msg(&run.client_out).1),
                Role::Server => msg_text(&split_msg(&run.server_out).1),
            };
            self.check(pairing, Part::Msg, &side(ours), &side(reference));
            // The oracle's own pair is the control: the rules of the mirror
            // hold there, or they are wrong.
            let mut mismatch = mirror(ours);
            for line in mirror(reference).lines() {
                mismatch.push_str(&format!("reference: {line}\n"));
            }
            self.check(pairing, Part::Mirror, &mismatch, "");
        }
        if ours.client_codes.iter().all(|&code| code == 0) && !ours.client_keylog.is_empty() {
            *self.handshakes.entry(role).or_default() += ours.client_codes.len();
        }
    }

    /// Reads each session file `run` left with both binaries' `sess_id`,
    /// as text and as DER, which must agree byte for byte.
    fn sessions(&mut self, case: &Case, role: Role, run: &Run, oracle: &Path, ours: &Path) {
        for file in &run.sessions {
            self.sessions += 1;
            for args in [&["-text", "-noout"][..], &["-outform", "DER"][..]] {
                let output = |binary: &Path| {
                    let output = command(binary)
                        .arg("sess_id")
                        .arg("-in")
                        .arg(file)
                        .args(args)
                        .stdin(Stdio::null())
                        .output_in_time()
                        .expect("sess_id runs");
                    (
                        output.status.code(),
                        output.stdout,
                        readable(&output.stderr),
                    )
                };
                let (theirs, mine) = (output(oracle), output(ours));
                if theirs != mine {
                    self.found.push(Found {
                        case: case.clone(),
                        role,
                        part: Part::SessId,
                        detail: format!(
                            "{} {args:?}:\n{}",
                            file.display(),
                            diff(
                                &String::from_utf8_lossy(&mine.1),
                                &String::from_utf8_lossy(&theirs.1)
                            )
                        ),
                    });
                }
            }
        }
    }

    /// Prints the report, and fails on a difference not in `DIFFERENCES`
    /// and on an entry there that differed in none of the cases it covers.
    fn report(self, test: &str, oracle: &Oracle) {
        eprintln!(
            "{test} {}: {} runs; compared as client {}, as server {}; sessions completed as client {}, as server {}; session files read with sess_id {}",
            oracle.version,
            self.runs,
            self.compared.get(&Role::Client).copied().unwrap_or(0),
            self.compared.get(&Role::Server).copied().unwrap_or(0),
            self.handshakes.get(&Role::Client).copied().unwrap_or(0),
            self.handshakes.get(&Role::Server).copied().unwrap_or(0),
            self.sessions,
        );
        for (index, name) in &self.used {
            if let Some(entry) = DIFFERENCES.get(*index) {
                eprintln!(
                    "  listed {:?} {:?}: {name} ({})",
                    entry.role, entry.part, entry.rule
                );
            }
        }
        // The parity target is 4.1 (ADR 0005): another oracle must give
        // the same exit codes and key logs, and its other output is
        // reported.
        let strict = oracle.at_least(4, 1);
        let mut unlisted = Vec::new();
        for found in &self.found {
            let printed = matches!(
                found.part,
                Part::Suite | Part::Stderr | Part::Stdout | Part::Msg
            );
            let known = printed && !strict;
            eprintln!(
                "  {} {:?} {:?}: {}",
                if known { "other" } else { "DIFFERS" },
                found.role,
                found.part,
                found.case.name
            );
            if !known {
                eprintln!("{}", found.detail);
                unlisted.push(format!(
                    "{} {:?} {:?}",
                    found.case.name, found.role, found.part
                ));
            }
        }
        let mut unused = Vec::new();
        for (index, entry) in DIFFERENCES.iter().enumerate() {
            let applies = entry.shows(oracle) && self.cases.iter().any(|case| entry.names(case));
            if !applies || self.used.iter().any(|(used, _)| *used == index) {
                continue;
            }
            let note = if entry.always {
                ""
            } else {
                " (not every run differs)"
            };
            eprintln!(
                "  unused {:?} {:?}: {}{note}",
                entry.role, entry.part, entry.case
            );
            if entry.always {
                unused.push(format!("{} {:?} {:?}", entry.case, entry.role, entry.part));
            }
        }
        assert!(
            unlisted.is_empty(),
            "{test} {}: differences not in DIFFERENCES: {unlisted:?}",
            oracle.version
        );
        assert!(
            unused.is_empty(),
            "{test} {}: DIFFERENCES entries that no longer differ: {unused:?}",
            oracle.version
        );
    }
}

/// Runs every case against every oracle in both pairings.
fn matrix(test: &str, cases: &[Case]) {
    matrix_since(test, cases, None);
}

/// [`matrix`], against the oracles of release `since` and later alone,
/// for options older ones do not have.
fn matrix_since(test: &str, cases: &[Case], since: Option<(u32, u32)>) {
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let ours = oxi_ssl();
    for oracle in &found {
        if let Some((major, minor)) = since
            && !oracle.at_least(major, minor)
        {
            eprintln!(
                "SKIP {test} {}: the options are those of {major}.{minor} and later",
                oracle.version
            );
            continue;
        }
        let dir = scratch(test, oracle);
        let mut tally = Tally {
            cases: cases.to_vec(),
            ..Tally::default()
        };
        for case in cases {
            let reference = run(
                case,
                &oracle.path,
                &oracle.path,
                &oracle.path,
                &dir,
                "oracle",
            );
            tally.runs += 1;
            tally.sessions(case, Role::Client, &reference, &oracle.path, ours);
            if case.both {
                let client = run(case, &oracle.path, ours, &oracle.path, &dir, "client");
                tally.runs += 1;
                tally.compare(case, Role::Client, oracle, &reference, &client);
                tally.sessions(case, Role::Client, &client, &oracle.path, ours);
            }
            let server = run(case, ours, &oracle.path, &oracle.path, &dir, "server");
            tally.runs += 1;
            tally.compare(case, Role::Server, oracle, &reference, &server);
            tally.sessions(case, Role::Server, &server, &oracle.path, ours);
        }
        tally.report(test, oracle);
    }
}

/// `ping\n`, sent before stdin ends, which closes the client.
const PING: &[u8] = b"ping\n";

#[test]
fn msg_lines() {
    let tls13 = || {
        let mut server = identity("ed25519");
        server.extend(strings(&[
            "-brief",
            "-msg",
            "-tls1_3",
            "-ciphersuites",
            "TLS_AES_128_GCM_SHA256",
        ]));
        server
    };
    let tls12 = || {
        let mut server = identity("ed25519");
        server.extend(strings(&[
            "-brief",
            "-msg",
            "-tls1_2",
            "-cipher",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
        ]));
        server
    };
    let client = |extra: &[&str]| {
        let mut args = trusting("ed25519");
        args.extend(strings(&["-brief", "-msg"]));
        args.extend(strings(extra));
        args
    };
    let with = |mut args: Vec<String>, extra: &[&str]| {
        args.extend(strings(extra));
        args
    };
    let msg_case = |name: &str, server: Vec<String>, clients: Vec<Client>| Case {
        name: name.to_string(),
        server,
        clients,
        both: true,
        listening: true,
    };
    // No tickets in TLS 1.3 unless a client waits for them, and a TLS 1.2
    // client that keeps its session, so every client reads all the server
    // writes before its stdin ends.
    let client_auth = ["-Verify", "1", "-CAfile", &fixture("self/ed25519.pem")].map(str::to_string);
    let client_cert = identity("ed25519");
    let mut cases = vec![
        msg_case(
            "msg/13",
            with(tls13(), &["-num_tickets", "0"]),
            vec![Client::new(client(&[]), None)],
        ),
        msg_case(
            "msg/13-hrr",
            with(tls13(), &["-num_tickets", "0", "-groups", "secp256r1"]),
            vec![Client::new(client(&[]), None)],
        ),
        msg_case(
            "msg/13-resumed",
            with(tls13(), &["-num_tickets", "1"]),
            vec![
                Client::new(client(&["-sess_out", "first.pem"]), Some("first.pem")),
                Client::new(
                    client(&["-sess_in", "first.pem", "-sess_out", "second.pem"]),
                    Some("second.pem"),
                ),
            ],
        ),
        msg_case(
            "msg/13-alert",
            with(tls13(), &["-num_tickets", "0"]),
            vec![Client::new(
                {
                    let mut args = trusting("mldsa44");
                    args.extend(strings(&["-brief", "-msg"]));
                    args
                },
                None,
            )],
        ),
        msg_case(
            "msg/12",
            tls12(),
            vec![Client::new(
                client(&["-sess_out", "session.pem"]),
                Some("session.pem"),
            )],
        ),
        msg_case(
            "msg/12-resumed",
            tls12(),
            vec![
                Client::new(client(&["-sess_out", "first.pem"]), Some("first.pem")),
                Client::new(
                    client(&["-sess_in", "first.pem", "-sess_out", "second.pem"]),
                    Some("second.pem"),
                ),
            ],
        ),
    ];
    let mut server = with(tls13(), &["-num_tickets", "0"]);
    server.extend(client_auth.iter().cloned());
    let mut args = client(&[]);
    args.extend(client_cert.iter().cloned());
    cases.push(msg_case(
        "msg/13-client-auth",
        server,
        vec![Client::new(args, None)],
    ));
    let mut server = tls12();
    server.extend(client_auth.iter().cloned());
    let mut args = client(&["-sess_out", "session.pem"]);
    args.extend(client_cert.iter().cloned());
    cases.push(msg_case(
        "msg/12-client-auth",
        server,
        vec![Client::new(args, Some("session.pem"))],
    ));
    // A stapled response, for OCSP part 1's leaf16 (Ed25519, which the
    // pinned suites take): in the TLS 1.3 Certificate's entry, and in a
    // TLS 1.2 CertificateStatus after the Certificate.
    let stapling = |mut server: Vec<String>| {
        server.splice(0..4, staple_server("", &[]).into_iter().take(4));
        server.push("-status_file".into());
        server.push(
            ocsp_fixture("responses/ca-no-nonce.der")
                .to_str()
                .expect("utf-8")
                .into(),
        );
        server
    };
    let stapled_client = |extra: &[&str]| {
        let mut args = vec![
            "-CAfile".to_string(),
            ocsp_fixture("certs/ca.pem").to_str().expect("utf-8").into(),
            "-verify_return_error".into(),
            "-brief".into(),
            "-msg".into(),
            "-status".into(),
        ];
        args.extend(strings(extra));
        args
    };
    cases.push(msg_case(
        "msg/13-stapled",
        stapling(with(tls13(), &["-num_tickets", "0"])),
        vec![Client::new(stapled_client(&[]), None)],
    ));
    cases.push(msg_case(
        "msg/12-stapled",
        stapling(tls12()),
        vec![Client::new(
            stapled_client(&["-sess_out", "session.pem"]),
            Some("session.pem"),
        )],
    ));
    matrix("msg_lines", &cases);
}

#[test]
fn every_tls13_group_and_suite() {
    let mut cases = Vec::new();
    for group in [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024",
        "x25519",
        "x448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "ffdhe2048",
        "ffdhe3072",
        "ffdhe4096",
        "ffdhe6144",
        "ffdhe8192",
    ] {
        let mut server = identity("mldsa65");
        server.extend(strings(&["-brief", "-tls1_3", "-groups", group]));
        let mut client = trusting("mldsa65");
        client.extend(strings(&["-brief", "-tls1_3", "-groups", group]));
        cases.push(Case::new(&format!("group/{group}"), server, client, PING));
    }
    // The group a server picks from FFDHE groups among others: its own
    // `-groups`, `/` ending a tuple, or its default, against the client's.
    for (name, server_groups, client_groups) in [
        ("ffdhe-share-and-x25519", "", "ffdhe2048:x25519"),
        ("x25519-share-and-ffdhe", "", "x25519:ffdhe2048"),
        ("ffdhe-server-default-client", "ffdhe2048", ""),
        ("one-tuple", "x25519:ffdhe2048", "ffdhe2048:x25519"),
        ("two-tuples", "x25519/ffdhe2048", "ffdhe2048:x25519"),
        (
            "client-order-in-a-tuple",
            "ffdhe2048:ffdhe3072",
            "*ffdhe3072:*ffdhe2048",
        ),
        ("ffdhe4096-to-default", "", "ffdhe4096"),
    ] {
        let mut server = identity("mldsa65");
        server.extend(strings(&["-brief", "-tls1_3"]));
        let mut client = trusting("mldsa65");
        client.extend(strings(&["-brief", "-tls1_3"]));
        for (args, groups) in [(&mut server, server_groups), (&mut client, client_groups)] {
            if !groups.is_empty() {
                args.extend(strings(&["-groups", groups]));
            }
        }
        cases.push(Case::new(&format!("groups/{name}"), server, client, PING));
    }
    for suite in [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_CCM_SHA256",
        "TLS_AES_128_CCM_8_SHA256",
    ] {
        let mut server = identity("mldsa65");
        server.extend(strings(&["-brief", "-tls1_3", "-ciphersuites", suite]));
        let mut client = trusting("mldsa65");
        client.extend(strings(&["-brief", "-ciphersuites", suite]));
        // OpenSSL takes CCM_8 at security level 0 alone, where its
        // default TLS 1.2 list holds suites the library has no name for.
        if suite.ends_with("CCM_8_SHA256") {
            let level0 = ["-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=0"];
            server.extend(strings(&level0));
            client.extend(strings(&level0));
        }
        cases.push(Case::new(&format!("suite/{suite}"), server, client, PING));
    }
    matrix("every_tls13_group_and_suite", &cases);
}

#[test]
fn every_tls12_suite() {
    let mut cases = Vec::new();
    for &suite in Tls12CipherSuite::ALL {
        let name = suite.openssl_name();
        let cipher = if name.ends_with("CCM8") {
            format!("{name}:@SECLEVEL=0")
        } else {
            name.to_string()
        };
        let kx = suite.key_exchange();
        // The TLS library's server needs a certificate, so the PSK suites
        // are served with one too; `-cipher` keeps them to the suite.
        let (mut server, mut client) = if kx.uses_psk() && !name.starts_with("RSA-PSK") {
            (identity("ecdsa_secp256r1_sha256"), Vec::new())
        } else if name.contains("ECDSA") {
            (
                identity("ecdsa_secp256r1_sha256"),
                trusting("ecdsa_secp256r1_sha256"),
            )
        } else {
            (identity("rsa_pss_rsae"), trusting("rsa_pss_rsae"))
        };
        if kx.uses_psk() {
            server.extend(strings(&["-psk", PSK]));
            client.extend(strings(&["-psk", PSK]));
        }
        server.extend(strings(&["-brief", "-tls1_2", "-cipher", &cipher]));
        client.extend(strings(&["-brief", "-tls1_2", "-cipher", &cipher]));
        cases.push(Case::new(&format!("tls12/{name}"), server, client, PING));
    }
    matrix("every_tls12_suite", &cases);
}

#[test]
fn certificates_client_auth_alpn_and_sni() {
    let mut cases = Vec::new();
    for (key, versions) in [
        ("mldsa65", &["-tls1_3"][..]),
        ("ecdsa_secp256r1_sha256", &["-tls1_3", "-tls1_2"][..]),
        ("ed25519", &["-tls1_3", "-tls1_2"][..]),
        ("rsa_pss_rsae", &["-tls1_3", "-tls1_2"][..]),
        ("rsa_3prime", &["-tls1_3", "-tls1_2"][..]),
    ] {
        for version in versions {
            let mut server = identity(key);
            server.extend(strings(&["-brief", version]));
            let mut client = trusting(key);
            client.extend(strings(&["-brief", "-verify_hostname", "localhost"]));
            cases.push(Case::new(
                &format!("cert/{key}{version}"),
                server,
                client,
                PING,
            ));
        }
    }
    // Client authentication: an ML-DSA chain in TLS 1.3, ECDSA in TLS 1.2.
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_3", "-Verify", "2", "-CAfile"]));
    server.push(fixture("chain/root.pem"));
    let mut client = trusting("ecdsa_secp256r1_sha256");
    client.extend(strings(&["-brief", "-cert"]));
    client.extend([
        fixture("chain/leaf.pem"),
        "-cert_chain".into(),
        fixture("chain/intermediate.pem"),
        "-key".into(),
        fixture("chain/leaf.key"),
    ]);
    cases.push(Case::new("client-auth/tls1_3", server, client, PING));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_2", "-Verify", "1", "-CAfile"]));
    server.push(fixture("self/ed25519.pem"));
    let mut client = trusting("ecdsa_secp256r1_sha256");
    client.extend(strings(&["-brief"]));
    client.extend(identity("ed25519"));
    cases.push(Case::new("client-auth/tls1_2", server, client, PING));
    // A client with no certificate, which -Verify refuses.
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_3", "-Verify", "1"]));
    let mut client = trusting("ecdsa_secp256r1_sha256");
    client.extend(strings(&["-brief"]));
    cases.push(Case::new("client-auth/missing", server, client, PING));
    for version in ["-tls1_3", "-tls1_2"] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", version, "-alpn", "h2,http/1.1"]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", "-alpn", "http/1.1,h2"]));
        cases.push(Case::new(&format!("alpn{version}"), server, client, PING));
        for name in ["localhost", "other.example"] {
            let mut server = identity("ecdsa_secp256r1_sha256");
            server.extend(strings(&[
                "-brief",
                version,
                "-servername",
                "localhost",
                "-cert2",
            ]));
            server.extend([
                fixture("self/ed25519.pem"),
                "-key2".into(),
                fixture("self/ed25519.key"),
            ]);
            let client = strings(&["-brief", "-servername", name]);
            cases.push(Case::new(
                &format!("sni{version}/{name}"),
                server,
                client,
                PING,
            ));
        }
    }
    matrix("certificates_client_auth_alpn_and_sni", &cases);
}

#[test]
fn resumption_psk_and_early_data() {
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", version]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", "-reconnect"]));
        let mut case = Case::new(&format!("reconnect{version}"), server, client, PING);
        case.clients.truncate(1);
        cases.push(case.with_connections(6));
        // A session file written and then resumed by one binary, by the
        // other, and, in TLS 1.2, by ticket and by session ID. The suite is
        // pinned: OpenSSL's server takes a TLS 1.3 ticket only under a
        // suite of its hash, and the clients would offer different ones.
        let pin = if version == "-tls1_3" {
            ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]
        } else {
            ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]
        };
        let mut kinds = vec![("", &[][..])];
        if version == "-tls1_2" {
            kinds.push(("-id", &["-no_ticket"][..]));
        }
        for (kind, extra) in kinds {
            for (cross, swapped) in [
                ("", [false, false]),
                ("/written-by-other", [true, false]),
                ("/read-by-other", [false, true]),
            ] {
                let mut server = identity("ecdsa_secp256r1_sha256");
                server.extend(strings(&["-brief", version]));
                let mut first = trusting("ecdsa_secp256r1_sha256");
                first.extend(strings(&["-brief", "-sess_out", "session.pem"]));
                first.extend(strings(extra));
                first.extend(strings(&pin));
                let mut second = trusting("ecdsa_secp256r1_sha256");
                second.extend(strings(&["-brief", "-sess_in", "session.pem"]));
                second.extend(strings(extra));
                second.extend(strings(&pin));
                let mut clients = vec![
                    Client::new(first, Some("session.pem")),
                    Client::new(second, None),
                ];
                for (client, swapped) in clients.iter_mut().zip(swapped) {
                    client.swapped = swapped;
                }
                cases.push(Case {
                    name: format!("sess{version}{kind}{cross}"),
                    server,
                    clients,
                    both: true,
                    listening: true,
                });
            }
        }
    }
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&[
        "-brief",
        "-tls1_2",
        "-psk",
        PSK,
        "-psk_hint",
        "hint",
    ]));
    let client = strings(&["-brief", "-tls1_2", "-psk", PSK]);
    cases.push(Case::new("psk/tls1_2", server, client, PING));
    // A server with a pre-shared key and no certificate, in TLS 1.2, and
    // with both versions offered, which TLS 1.3's external PSK serves; the
    // PSK session's file too.
    for (name, version) in [
        ("psk/nocert-tls1_2", &["-tls1_2"][..]),
        ("psk/nocert", &[][..]),
    ] {
        let mut server = strings(&["-brief", "-nocert", "-psk", PSK, "-psk_hint", "hint"]);
        server.extend(strings(version));
        let mut first = strings(&["-brief", "-psk", PSK, "-sess_out", "psk-session.pem"]);
        first.extend(strings(version));
        let mut second = strings(&["-brief", "-psk", PSK, "-sess_in", "psk-session.pem"]);
        second.extend(strings(version));
        cases.push(Case {
            name: name.to_string(),
            server,
            clients: vec![
                Client::new(first, Some("psk-session.pem")),
                Client::new(second, None),
            ],
            both: true,
            listening: true,
        });
    }
    // TLS 1.3's external PSK beside a certificate: taken under a SHA-256
    // suite, and passed over for a full handshake under a SHA-384 one, as
    // the server picks the suite first; the suite is pinned, as the
    // clients would offer different ones first. Then an unknown identity,
    // which a server with a certificate meets with a full handshake, and
    // the key alone with no key exchange (psk_ke), which the server takes
    // only when it prefers it and both allow it.
    for (name, suite) in [
        ("psk/tls1_3", "TLS_AES_128_GCM_SHA256"),
        ("psk/tls1_3-sha384", "TLS_AES_256_GCM_SHA384"),
    ] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", "-tls1_3", "-psk", PSK]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", "-psk", PSK, "-ciphersuites", suite]));
        cases.push(Case::new(name, server.clone(), client.clone(), PING));
        if name == "psk/tls1_3" {
            client.extend(strings(&["-psk_identity", "someone"]));
            cases.push(Case::new("psk/tls1_3-unknown", server, client, PING));
        }
    }
    for (name, server_kex, client_kex) in [
        (
            "psk/no-dhe",
            &["-allow_no_dhe_kex", "-prefer_no_dhe_kex"][..],
            &["-allow_no_dhe_kex"][..],
        ),
        (
            "psk/no-dhe-not-preferred",
            &["-allow_no_dhe_kex"][..],
            &["-allow_no_dhe_kex"][..],
        ),
        (
            "psk/no-dhe-not-allowed",
            &["-allow_no_dhe_kex", "-prefer_no_dhe_kex"][..],
            &[][..],
        ),
    ] {
        let mut server = strings(&["-brief", "-nocert", "-tls1_3", "-psk", PSK]);
        server.extend(strings(server_kex));
        let mut client = strings(&["-brief", "-psk", PSK]);
        client.extend(strings(client_kex));
        cases.push(Case::new(name, server, client, PING));
    }
    // 0-RTT data: taken; not sent, as the server's tickets allow none; and
    // refused, as the server takes a ticket once with 0-RTT on, which the
    // third client's replay of the second's session file meets.
    let early = early_file().to_str().expect("utf-8").to_string();
    for (name, extra, replay) in [
        ("early/taken", "-early_data", false),
        ("early/not-allowed", "", false),
        ("early/replayed", "-early_data", true),
    ] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", "-tls1_3"]));
        if !extra.is_empty() {
            server.push(extra.into());
        }
        let pin = ["-ciphersuites", "TLS_AES_256_GCM_SHA384"];
        let mut first = trusting("ecdsa_secp256r1_sha256");
        first.extend(strings(&["-brief", "-sess_out", "early-session.pem"]));
        first.extend(strings(&pin));
        // The full output says whether the server took the data. The
        // client stays until it has saved the server's new ticket, so that
        // it prints the tickets before its stdin ends.
        let resumed = |file: &str| {
            let mut args = trusting("ecdsa_secp256r1_sha256");
            args.extend(strings(&[
                "-sess_in",
                "early-session.pem",
                "-early_data",
                &early,
            ]));
            args.extend(strings(&["-sess_out", file]));
            args.extend(strings(&pin));
            args
        };
        let mut clients = vec![
            Client::new(first, Some("early-session.pem")),
            Client::new(resumed("early-session-2.pem"), Some("early-session-2.pem")),
        ];
        // The replay gets a full handshake, and so the server's two
        // tickets.
        if replay {
            clients.push(
                Client::new(resumed("early-session-3.pem"), Some("early-session-3.pem"))
                    .printing(2),
            );
        }
        cases.push(Case {
            name: name.to_string(),
            server,
            clients,
            both: true,
            listening: true,
        });
    }
    matrix("resumption_psk_and_early_data", &cases);
}

/// The 0-RTT data file of the early cases, written once and in whole by
/// a rename: rewriting it while another test's client reads it could hand
/// that client a cut file.
fn early_file() -> PathBuf {
    static FILE: OnceLock<PathBuf> = OnceLock::new();
    FILE.get_or_init(|| {
        let data = b"early data\n";
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli_s_client_server-early.txt");
        if fs::read(&path).ok().as_deref() != Some(&data[..]) {
            let part = path.with_extension(format!("{}.part", std::process::id()));
            fs::write(&part, data).expect("early data file");
            fs::rename(&part, &path).expect("early data file");
        }
        path
    })
    .clone()
}

impl Case {
    /// The server takes `connections` connections from the one client.
    fn with_connections(mut self, connections: usize) -> Self {
        self.server
            .extend(strings(&["-naccept", &connections.to_string()]));
        self
    }
}

#[test]
fn refusals_alerts_and_a_failed_connect() {
    let mut cases = Vec::new();
    for (bad, extra) in [
        ("bad/unknown-ca", ""),
        ("bad/expired", ""),
        ("bad/wrong-host", "localhost"),
    ] {
        let server = strings(&[
            "-brief",
            "-cert",
            &fixture(&format!("{bad}.pem")),
            "-key",
            &fixture(&format!("{bad}.key")),
        ]);
        let mut client = strings(&[
            "-brief",
            "-verify_return_error",
            "-CAfile",
            &fixture("chain/root.pem"),
        ]);
        if !extra.is_empty() {
            client.extend(strings(&["-verify_hostname", extra]));
        }
        cases.push(Case::new(
            &format!("refused/{bad}"),
            server.clone(),
            client.clone(),
            PING,
        ));
        if bad == "bad/unknown-ca" {
            // The full summary of the handshake the refusal ends at the
            // Certificate: the refused chain, no peer certificate.
            let mut full = client.clone();
            full.retain(|arg| arg != "-brief");
            full.extend(strings(&["-ciphersuites", "TLS_AES_128_GCM_SHA256"]));
            cases.push(Case::new(
                "refused-full/unknown-ca",
                server.clone(),
                full,
                PING,
            ));
        }
        client.retain(|arg| arg != "-verify_return_error");
        cases.push(Case::new(
            &format!("reported/{bad}"),
            strings(&[
                "-brief",
                "-cert",
                &fixture(&format!("{bad}.pem")),
                "-key",
                &fixture(&format!("{bad}.key")),
            ]),
            client,
            PING,
        ));
    }
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_2"]));
    cases.push(Case::new(
        "alert/protocol_version",
        server,
        strings(&["-brief", "-tls1_3"]),
        PING,
    ));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&[
        "-brief",
        "-tls1_2",
        "-cipher",
        "AES128-GCM-SHA256",
    ]));
    cases.push(Case::new(
        "alert/handshake_failure",
        server,
        strings(&[
            "-brief",
            "-tls1_2",
            "-cipher",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
        ]),
        PING,
    ));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-alpn", "h2"]));
    cases.push(Case::new(
        "alert/no_application_protocol",
        server,
        strings(&["-brief", "-alpn", "http/1.1"]),
        PING,
    ));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_3", "-groups", "x448"]));
    cases.push(Case::new(
        "alert/no_shared_group",
        server,
        strings(&["-brief", "-groups", "secp256r1"]),
        PING,
    ));
    let mut failed = Case::new("connect/refused", Vec::new(), strings(&["-brief"]), PING);
    failed.listening = false;
    cases.push(failed);
    let mut failed = Case::new("connect/refused-full", Vec::new(), Vec::new(), PING);
    failed.listening = false;
    cases.push(failed);
    matrix("refusals_alerts_and_a_failed_connect", &cases);
}

/// How long a peer that does not speak TLS waits for the side under test
/// to close the connection: the oracles close it at once.
const NOT_TLS_WAIT: Duration = Duration::from_secs(10);

/// The first bytes of an HTTP request.
const HTTP_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

/// An alert record of version 4.3, which starts no TLS record.
const VERSION_4_ALERT: &[u8] = &[21, 4, 3, 0, 2, 2, 42];

/// A handshake record header that claims 18,433 bytes, more than any
/// record may hold (2^14 + 2048), and some bytes after it.
const OVERSIZED_HEADER: &[u8] = &[
    22, 3, 1, 0x48, 0x01, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
];

/// Each binary's `s_server` sent an HTTP request and an oversized record
/// header by a peer that does not speak TLS, and each binary's `s_client`
/// sent them in answer to its ClientHello: both refuse at once, after the
/// five bytes of a header, with the oracle's output, alert, and handshake
/// byte count. Then a peer that speaks only the start of TLS 1.3: a
/// client's ServerHello followed by an alert in the clear, which both
/// oracles' clients answer with unexpected_message, and a server's
/// ClientHello followed by a `change_cipher_spec` under record version
/// 0x0301, which both oracles' servers and the library refuse, and
/// ClientHellos whose `certificate_authorities` names are crafted
/// ([`CA_NAMES`]), which both oracles' servers answer with a ServerHello
/// or `decode_error` by how they read a Name. Last,
/// a peer that finishes a handshake of TLS 1.3 or TLS 1.2 with the TLS
/// library and then sends an HTTP request or an alert of version 4.3:
/// past its first record a peer speaks TLS, so both oracles answer with
/// an alert, unexpected_message in TLS 1.3 and protocol_version in TLS
/// 1.2, which the library reads. The peer waits [`NOT_TLS_WAIT`] for the
/// side to close, so a side that waits for a record that never ends shows
/// in `Part::Answer`.
#[test]
fn a_peer_that_does_not_speak_tls() {
    use oxi_ssl::tls::ProtocolVersion::{Tls12, Tls13};
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP a_peer_that_does_not_speak_tls: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let ours = oxi_ssl();
    // The suite is pinned, as no handshake gets far enough to choose one.
    let suite = strings(&["-ciphersuites", "TLS_AES_128_GCM_SHA256"]);
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(suite.clone());
    let mut client = suite.clone();
    client.extend(strings(&["-groups", "x25519"]));
    let both = [Role::Client, Role::Server];
    let peers: [(&str, &[Role], Peer); 4] = [
        ("http-request", &both, Peer::Raw(|_| HTTP_REQUEST.to_vec())),
        (
            "oversized-header",
            &both,
            Peer::Raw(|_| OVERSIZED_HEADER.to_vec()),
        ),
        (
            "clear-alert-after-server-hello",
            &[Role::Client],
            Peer::Raw(server_hello_then_clear_alert),
        ),
        (
            "record-version-0301-after-client-hello",
            &[Role::Server],
            Peer::Raw(|_| [client_hello(), vec![20, 3, 1, 0, 1, 1]].concat()),
        ),
    ];
    let mut cases = Vec::new();
    for (name, roles, peer) in peers {
        for &role in roles {
            let case = Case::new(
                &format!("not-tls/{name}-to-{role:?}").to_lowercase(),
                server.clone(),
                client.clone(),
                PING,
            );
            cases.push((case, role, peer));
        }
    }
    // A ClientHello whose certificate_authorities lists a crafted name:
    // the names both oracles take and those they answer with decode_error.
    let ca_peers: [Respond; 9] = [
        authorities_client_hello::<0>,
        authorities_client_hello::<1>,
        authorities_client_hello::<2>,
        authorities_client_hello::<3>,
        authorities_client_hello::<4>,
        authorities_client_hello::<5>,
        authorities_client_hello::<6>,
        authorities_client_hello::<7>,
        authorities_client_hello::<8>,
    ];
    for (name, respond) in CA_NAMES.iter().zip(ca_peers) {
        let case = Case::new(
            &format!("not-tls/ca-name-{name}-to-server"),
            server.clone(),
            client.clone(),
            PING,
        );
        cases.push((case, Role::Server, Peer::Raw(respond)));
    }
    // Malformed ffdhe2048 shares, each way: the side refuses with
    // illegal_parameter, as both oracles do.
    let mut ffdhe_client = suite.clone();
    ffdhe_client.extend(strings(&["-groups", "ffdhe2048"]));
    let ffdhe_peers: [(Respond, Respond); 7] = [
        (ffdhe_client_hello::<0>, ffdhe_server_hello::<0>),
        (ffdhe_client_hello::<1>, ffdhe_server_hello::<1>),
        (ffdhe_client_hello::<2>, ffdhe_server_hello::<2>),
        (ffdhe_client_hello::<3>, ffdhe_server_hello::<3>),
        (ffdhe_client_hello::<4>, ffdhe_server_hello::<4>),
        (ffdhe_client_hello::<5>, ffdhe_server_hello::<5>),
        (ffdhe_client_hello::<6>, ffdhe_server_hello::<6>),
    ];
    for (name, (to_server, to_client)) in BAD_FFDHE_SHARES.iter().zip(ffdhe_peers) {
        for (role, respond) in [(Role::Server, to_server), (Role::Client, to_client)] {
            let case = Case::new(
                &format!("not-tls/ffdhe-share-{name}-to-{role:?}").to_lowercase(),
                server.clone(),
                ffdhe_client.clone(),
                PING,
            );
            cases.push((case, role, Peer::Raw(respond)));
        }
    }
    for version in [Tls13, Tls12] {
        let flag = match version {
            Tls13 => "-tls1_3",
            _ => "-tls1_2",
        };
        let mut options = vec![flag.to_string()];
        options.extend(match version {
            Tls13 => suite.clone(),
            _ => strings(&["-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"]),
        });
        let mut server = identity("ed25519");
        server.extend(options.clone());
        let mut client = options.clone();
        client.extend(strings(&["-groups", "x25519"]));
        for (name, bytes) in [
            ("http-request", HTTP_REQUEST),
            ("version-4-alert", VERSION_4_ALERT),
        ] {
            for role in both {
                let case = Case::new(
                    &format!("not-tls/after-handshake-{name}{flag}-to-{role:?}").to_lowercase(),
                    server.clone(),
                    client.clone(),
                    PING,
                );
                cases.push((case, role, Peer::AfterHandshake(version, bytes)));
            }
        }
    }
    for oracle in &found {
        let dir = scratch("a_peer_that_does_not_speak_tls", oracle);
        let mut tally = Tally {
            cases: cases.iter().map(|(case, ..)| case.clone()).collect(),
            ..Tally::default()
        };
        for (case, role, peer) in &cases {
            let reference = not_tls(case, *role, &oracle.path, *peer, &dir);
            let run = not_tls(case, *role, ours, *peer, &dir);
            tally.runs += 2;
            tally.compare(case, *role, oracle, &reference, &run);
            let pairing = Pairing {
                case,
                role: *role,
                oracle,
            };
            tally.check(pairing, Part::Answer, &run.answer, &reference.answer);
        }
        tally.report("a_peer_that_does_not_speak_tls", oracle);
    }
}

/// What a peer sends, given the first record the side under test sent:
/// a client's ClientHello, or nothing for a server.
type Respond = fn(&[u8]) -> Vec<u8>;

/// A peer that does not speak TLS, or stops speaking it.
#[derive(Clone, Copy)]
enum Peer {
    /// Sends what [`Respond`] makes.
    Raw(Respond),
    /// Finishes a handshake of this version with the TLS library, as the
    /// other side, then sends the bytes outside it.
    AfterHandshake(oxi_ssl::tls::ProtocolVersion, &'static [u8]),
}

/// Takes any server certificate: the peer checks how the side answers
/// bytes after the handshake, not who it is.
struct AnyCertificate;

impl oxi_ssl::tls::CertificateVerifier for AnyCertificate {
    fn verify(
        &self,
        _end_entity: &oxi_ssl::x509::Certificate,
        _intermediates: &[oxi_ssl::x509::Certificate],
        _ocsp_responses: &[Option<Vec<u8>>],
        _server_name: Option<&str>,
        _now: oxi_ssl::tls::UnixTime,
    ) -> Result<(), oxi_ssl::tls::Error> {
        Ok(())
    }
}

/// The time now, as the TLS library takes it.
fn unix_now() -> oxi_ssl::tls::UnixTime {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    oxi_ssl::tls::UnixTime(now)
}

/// A connection of the TLS library in `role`, the other side of the side
/// under test, of `version` alone, the cases' pinned suite and X25519: a
/// server with their Ed25519 identity, whose signatures have one length,
/// or a client that takes any certificate.
fn library_peer(role: Role, version: oxi_ssl::tls::ProtocolVersion) -> oxi_ssl::tls::Connection {
    use oxi_ssl::tls::{
        CertifiedKey, CipherSuite, ClientConfig, Connection, ServerConfig, Tls12CipherSuite,
    };
    let rng = || Box::new(oxi_ssl::rand::SystemRng);
    let suites = [CipherSuite::Aes128GcmSha256];
    let groups = [oxi_ssl::tls::NamedGroup::X25519];
    let tls12 = [Tls12CipherSuite::EcdheEcdsaAes128GcmSha256];
    match role {
        Role::Client => {
            let read = |path: String| fs::read(&path).unwrap_or_else(|err| panic!("{path}: {err}"));
            let certified = CertifiedKey::new(
                vec![
                    oxi_ssl::x509::Certificate::from_pem(&read(fixture("self/ed25519.pem")))
                        .expect("a certificate"),
                ],
                oxi_ssl::pkcs::PrivateKey::from_pem(&read(fixture("self/ed25519.key")))
                    .expect("a key"),
            )
            .expect("a certified key");
            let config = ServerConfig::builder(vec![certified])
                .protocol_versions(&[version])
                .cipher_suites(&suites)
                .tls12_cipher_suites(&tls12)
                .groups(&groups)
                .num_tickets(0)
                .build()
                .expect("a server");
            Connection::server(std::sync::Arc::new(config), rng())
        }
        Role::Server => {
            let config = ClientConfig::builder(std::sync::Arc::new(AnyCertificate))
                .protocol_versions(&[version])
                .cipher_suites(&suites)
                .tls12_cipher_suites(&tls12)
                .groups(&groups)
                .key_shares(&groups)
                .build()
                .expect("a client");
            Connection::client(std::sync::Arc::new(config), rng(), unix_now()).expect("a client")
        }
    }
}

/// Finishes `connection`'s handshake with the side at the other end of
/// `stream`, then sends `bytes` there outside TLS, and says what that side
/// did: the alert it sent, which `connection` reads, and whether it closed
/// the connection within [`NOT_TLS_WAIT`].
fn after_handshake(
    mut stream: TcpStream,
    mut connection: oxi_ssl::tls::Connection,
    bytes: &[u8],
) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut buf = [0u8; 1 << 16];
    let start = Instant::now();
    while connection.is_handshaking() {
        if stream.write_all(&connection.take_output()).is_err() {
            return "closed the connection in the handshake\n".to_string();
        }
        if start.elapsed() > START {
            return "did not finish the handshake\n".to_string();
        }
        match stream.read(&mut buf) {
            Ok(0) => return "closed the connection in the handshake\n".to_string(),
            Ok(n) => {
                if let Err(error) = connection.receive(&buf[..n], unix_now()) {
                    return format!("failed the handshake: {error:?}\n");
                }
            }
            Err(_) => {}
        }
    }
    let _ = stream.write_all(&connection.take_output());
    let _ = stream.write_all(bytes);
    let mut alert = "no alert".to_string();
    let start = Instant::now();
    let ended = loop {
        match stream.read(&mut buf) {
            Ok(0) => break "closed the connection",
            Ok(n) => {
                if let Err(error) = connection.receive(&buf[..n], unix_now()) {
                    alert = match error {
                        oxi_ssl::tls::Error::PeerAlert(description) => {
                            format!("alert {description:?}")
                        }
                        other => format!("{other:?}"),
                    };
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if start.elapsed() > NOT_TLS_WAIT {
                    break "kept the connection open";
                }
            }
            Err(_) => break "closed the connection",
        }
    };
    format!("{alert}\n{ended}\n")
}

/// A ClientHello of TLS 1.3 alone that a server of the pinned suite and an
/// ECDSA P-256 certificate answers: TLS_AES_128_GCM_SHA256, X25519 with
/// the base point as its share, and a 32-byte session ID.
fn client_hello() -> Vec<u8> {
    let mut extensions = vec![
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, // supported_versions
        0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d, // supported_groups
        0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x07, // signature_algorithms
        0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 9, // key_share
    ];
    extensions.extend([0; 31]);
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.push(32);
    body.extend(0..32);
    body.extend([0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend(
        u16::try_from(extensions.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend(extensions);
    handshake_record(1, &body)
}

/// The names of the `not-tls/ca-name-*` cases: one Name; the bytes the
/// review sent, `ff`; a Name and a byte after it; a PrintableString
/// holding `@`, which both oracles read; and values they refuse, a
/// UTF8String that is not UTF-8, a BMPString of odd length, an INTEGER and
/// a VisibleString, and a good name then a bad one. A server that takes
/// the ClientHello keeps the connection for [`NOT_TLS_WAIT`], so the other
/// forms both oracles take are the TLS library's own test's alone
/// (`tests::extended::authority_names_are_read_as_both_oracles_read_them`).
const CA_NAMES: [&str; 9] = [
    "good",
    "not-der",
    "trailing-byte",
    "printable-at",
    "utf8-not-utf8",
    "bmp-odd-length",
    "integer-value",
    "visible-value",
    "good-then-bad",
];

/// A TLV of `tag` holding `body`, of fewer than 128 bytes.
fn short_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(body.len()).expect("short")];
    out.extend_from_slice(body);
    out
}

/// The names the `K`-th of [`CA_NAMES`] lists.
fn ca_names(which: usize) -> Vec<Vec<u8>> {
    let cn = short_tlv(0x06, &[0x55, 0x04, 0x03]);
    let attribute = |oid: &[u8], tag: u8, value: &[u8]| {
        short_tlv(0x30, &[oid, &short_tlv(tag, value)].concat())
    };
    let name = |attributes: &[Vec<u8>]| short_tlv(0x30, &short_tlv(0x31, &attributes.concat()));
    let good = name(&[attribute(&cn, 0x0c, b"rootA")]);
    match which {
        0 => vec![good],
        1 => vec![vec![0xff]],
        2 => vec![[good.as_slice(), &[0]].concat()],
        3 => vec![name(&[attribute(&cn, 0x13, b"a@b")])],
        4 => vec![name(&[attribute(&cn, 0x0c, &[0xff, 0xfe])])],
        5 => vec![name(&[attribute(&cn, 0x1e, &[0, b'a', 0])])],
        6 => vec![name(&[attribute(&cn, 0x02, &[1])])],
        7 => vec![name(&[attribute(&cn, 0x1a, b"a")])],
        _ => vec![good, vec![0xff]],
    }
}

/// A ClientHello like [`client_hello`] with a `certificate_authorities`
/// extension that lists the names of the `K`-th of [`CA_NAMES`].
fn authorities_client_hello<const K: usize>(_: &[u8]) -> Vec<u8> {
    let names: Vec<u8> = ca_names(K)
        .iter()
        .flat_map(|name| {
            let mut entry = u16::try_from(name.len())
                .expect("short")
                .to_be_bytes()
                .to_vec();
            entry.extend_from_slice(name);
            entry
        })
        .collect();
    let mut data = u16::try_from(names.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    data.extend(names);
    let mut extensions = vec![
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, // supported_versions
        0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d, // supported_groups
        0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x07, // signature_algorithms
        0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 9, // key_share
    ];
    extensions.extend([0; 31]);
    extensions.extend([0x00, 0x2f]); // certificate_authorities
    extensions.extend(u16::try_from(data.len()).expect("short").to_be_bytes());
    extensions.extend(data);
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.push(32);
    body.extend(0..32);
    body.extend([0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend(
        u16::try_from(extensions.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend(extensions);
    handshake_record(1, &body)
}

/// The malformed ffdhe2048 shares of the `not-tls/ffdhe-share-*` cases:
/// `Y` of 0, 1, `p - 1`, `p`, and `2^2048 - 1`, above `p`, at the length of
/// `p`, and 2 in a byte less and a byte more (RFC 9846 §4.3.8.1).
const BAD_FFDHE_SHARES: [&str; 7] = ["0", "1", "p-1", "p", "above-p", "short", "long"];

/// The `which`-th of [`BAD_FFDHE_SHARES`].
fn bad_ffdhe_share(which: usize) -> Vec<u8> {
    let p = oxi_ssl::pkey::dh::Group::Ffdhe2048.p();
    let n = p.len();
    let small = |value: u8, len: usize| {
        let mut out = vec![0; len];
        out[len - 1] = value;
        out
    };
    let mut p_minus_1 = p.to_vec();
    p_minus_1[n - 1] -= 1;
    match which {
        0 => vec![0; n],
        1 => small(1, n),
        2 => p_minus_1,
        3 => p.to_vec(),
        4 => vec![0xff; n],
        5 => small(2, n - 1),
        _ => small(2, n + 1),
    }
}

/// A key_share extension of one entry, `group` and `share`, for a
/// ClientHello (`client`, inside a list) or a ServerHello.
fn key_share_extension(group: u16, share: &[u8], client: bool) -> Vec<u8> {
    let share_len = u16::try_from(share.len()).expect("short").to_be_bytes();
    let mut entry = group.to_be_bytes().to_vec();
    entry.extend(share_len);
    entry.extend_from_slice(share);
    let mut data = Vec::new();
    if client {
        data.extend(u16::try_from(entry.len()).expect("short").to_be_bytes());
    }
    data.extend(entry);
    let mut extension = vec![0x00, 0x33];
    extension.extend(u16::try_from(data.len()).expect("short").to_be_bytes());
    extension.extend(data);
    extension
}

/// A ClientHello like [`client_hello`] that lists ffdhe2048 alone and
/// shares it with the `K`-th of [`BAD_FFDHE_SHARES`].
fn ffdhe_client_hello<const K: usize>(_: &[u8]) -> Vec<u8> {
    let mut extensions = vec![
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, // supported_versions
        0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x01, 0x00, // supported_groups
        0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x07, // signature_algorithms
    ];
    extensions.extend(key_share_extension(0x0100, &bad_ffdhe_share(K), true));
    let mut body = vec![3, 3];
    body.extend([0; 32]);
    body.push(32);
    body.extend(0..32);
    body.extend([0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend(
        u16::try_from(extensions.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend(extensions);
    handshake_record(1, &body)
}

/// A ServerHello answering the ClientHello `hello` with TLS 1.3,
/// TLS_AES_128_GCM_SHA256 and ffdhe2048, the `K`-th of
/// [`BAD_FFDHE_SHARES`] as the server's share and the client's session ID
/// echoed, under 0x0303.
fn ffdhe_server_hello<const K: usize>(hello: &[u8]) -> Vec<u8> {
    let session_id = hello
        .get(43..)
        .and_then(|rest| rest.get(1..=usize::from(*rest.first()?)))
        .unwrap_or_default();
    let mut extensions = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]; // supported_versions
    extensions.extend(key_share_extension(0x0100, &bad_ffdhe_share(K), false));
    let mut body = vec![3, 3];
    body.extend(1..=32);
    body.push(u8::try_from(session_id.len()).expect("short"));
    body.extend_from_slice(session_id);
    body.extend([0x13, 0x01, 0x00]);
    body.extend(
        u16::try_from(extensions.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend(extensions);
    let mut record = handshake_record(2, &body);
    record[2] = 3;
    record
}

/// A plaintext handshake record under 0x0301 holding one message.
fn handshake_record(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut message = vec![msg_type, len[1], len[2], len[3]];
    message.extend_from_slice(body);
    let mut record = vec![22, 3, 1];
    record.extend(u16::try_from(message.len()).expect("short").to_be_bytes());
    record.extend(message);
    record
}

/// A ServerHello answering the ClientHello `hello` (the client's first
/// record) with TLS 1.3, TLS_AES_128_GCM_SHA256 and X25519, the base point
/// as the server's share and the client's session ID echoed, then a fatal
/// handshake_failure alert in the clear, under 0x0303.
fn server_hello_then_clear_alert(hello: &[u8]) -> Vec<u8> {
    // The record header, the message header, the version and the random.
    let session_id = hello
        .get(43..)
        .and_then(|rest| rest.get(1..=usize::from(*rest.first()?)))
        .unwrap_or_default();
    let mut extensions = vec![
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions
        0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 9, // key_share
    ];
    extensions.extend([0; 31]);
    let mut body = vec![3, 3];
    body.extend(1..=32);
    body.push(u8::try_from(session_id.len()).expect("short"));
    body.extend_from_slice(session_id);
    body.extend([0x13, 0x01, 0x00]);
    body.extend(
        u16::try_from(extensions.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend(extensions);
    let mut flight = handshake_record(2, &body);
    flight[2] = 3;
    flight.extend([21, 3, 3, 0, 2, 2, 40]);
    flight
}

/// One run of `binary` in `role` against `peer`, which sends what it sends
/// (of the client's first record, when `binary` is the client and the
/// peer [`Peer::Raw`]) and reads what comes back. A client against a peer
/// that finishes the handshake keeps its stdin open until the peer is
/// done.
fn not_tls(case: &Case, role: Role, binary: &Path, peer: Peer, dir: &Path) -> Run {
    let mut result = Run::default();
    match role {
        Role::Server => {
            let held = free_port();
            let port = held.number;
            let mut command = command(binary);
            command
                .current_dir(dir)
                .args(["s_server", "-accept", &format!("127.0.0.1:{port}")])
                .args(["-naccept", "1"])
                .args(&case.server);
            let process = Process::server(command);
            let start = Instant::now();
            let stream = loop {
                match TcpStream::connect(("127.0.0.1", port)) {
                    Ok(stream) => break Some(stream),
                    Err(_) if start.elapsed() < START => thread::sleep(Duration::from_millis(100)),
                    Err(_) => break None,
                }
            };
            result.answer = stream.map_or_else(
                || "no connection\n".to_string(),
                |stream| match peer {
                    Peer::Raw(respond) => answer(stream, respond, false),
                    Peer::AfterHandshake(version, bytes) => {
                        after_handshake(stream, library_peer(role, version), bytes)
                    }
                },
            );
            let (code, out, err) = process.finish();
            result.server_code = code;
            result.server_out = out;
            result.server_err = readable(&err);
        }
        Role::Client => {
            let listener = TcpListener::bind("127.0.0.1:0").expect("listens");
            let port = listener.local_addr().expect("address").port();
            let done = dir.join(format!("peer-done-{port}"));
            let _ = fs::remove_file(&done);
            let hold = matches!(peer, Peer::AfterHandshake(..)).then(|| Hold {
                file: done.clone(),
                tickets: None,
            });
            let peer = thread::spawn(move || {
                listener.set_nonblocking(true).expect("non-blocking");
                let start = Instant::now();
                let said = loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            stream.set_nonblocking(false).expect("blocking");
                            break match peer {
                                Peer::Raw(respond) => answer(stream, respond, true),
                                Peer::AfterHandshake(version, bytes) => {
                                    after_handshake(stream, library_peer(role, version), bytes)
                                }
                            };
                        }
                        Err(_) if start.elapsed() < START => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break "no connection\n".to_string(),
                    }
                };
                let _ = fs::write(&done, b"");
                said
            });
            let client = &case.clients[0];
            let mut command = command(binary);
            command
                .current_dir(dir)
                .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
                .args(&client.args);
            let (code, out, err) =
                Process::client(&mut command, client.stdin.clone(), hold).finish();
            result.answer = peer
                .join()
                .unwrap_or_else(|_| "peer panicked\n".to_string());
            let text = String::from_utf8_lossy(&out);
            if let Some(read) = text
                .lines()
                .find_map(|line| line.strip_prefix("SSL handshake has read "))
                .and_then(|rest| rest.split(" and written").next())
            {
                result.answer.push_str(&format!("handshake read {read}\n"));
            }
            result.client_codes.push(code);
            result.client_out = out;
            result.client_err = readable(&err);
        }
    }
    result
}

/// What the side at the other end of `stream` does with what `respond`
/// makes, which follows its first record when `after_record`: the bytes it
/// sends back, in hex, and whether it closes the connection within
/// [`NOT_TLS_WAIT`]. A server's answer to a ClientHello holds its random
/// flight, so only whether it closed is kept.
fn answer(mut stream: TcpStream, respond: Respond, after_record: bool) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let start = Instant::now();
    let mut buf = [0u8; 1 << 16];
    let mut first = Vec::new();
    while after_record && start.elapsed() < NOT_TLS_WAIT {
        let whole = first.len() >= 5
            && first.len() >= 5 + usize::from(u16::from_be_bytes([first[3], first[4]]));
        if whole {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => first.extend_from_slice(&buf[..n]),
            Err(_) => {}
        }
    }
    let bytes = respond(&first);
    let _ = stream.write_all(&bytes);
    let start = Instant::now();
    let mut sent = Vec::new();
    let ended = loop {
        match stream.read(&mut buf) {
            Ok(0) => break "closed the connection",
            Ok(n) => sent.extend_from_slice(&buf[..n]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if start.elapsed() > NOT_TLS_WAIT {
                    break "kept the connection open";
                }
            }
            Err(_) => break "closed the connection",
        }
    };
    // A server's answer to a ClientHello varies, but an alert it sends
    // instead does not.
    if !after_record && bytes.first() == Some(&22) && sent.first() != Some(&21) {
        return format!("{ended}\n");
    }
    let hex: String = sent.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sent [{hex}]\n{ended}\n")
}

/// A mebibyte of text lines, ended with the `CLOSE` line `-rev` stops at.
fn mebibyte() -> Vec<u8> {
    let mut data = Vec::with_capacity((1 << 20) + 64);
    let mut n = 0u32;
    while data.len() < 1 << 20 {
        data.extend(
            format!("line {n:07} of the mebibyte, padded to sixty-four bytes......\n").bytes(),
        );
        n += 1;
    }
    data.extend(b"CLOSE\n");
    data
}

#[test]
fn a_mebibyte_each_way() {
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", "-rev", version]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", "-ign_eof"]));
        cases.push(Case::new(
            &format!("mebibyte{version}"),
            server,
            client,
            &mebibyte(),
        ));
    }
    matrix("a_mebibyte_each_way", &cases);
}

/// Lines for the record settings to cut: short ones and one of 10,000
/// bytes, then `CLOSE`.
fn record_lines() -> Vec<u8> {
    let mut data = Vec::new();
    for n in 0..100 {
        data.extend(format!("record line {n:03}, which -rev sends back reversed\n").bytes());
    }
    data.extend((0..10_000u32).map(|n| b"0123456789abcdef"[(n % 16) as usize]));
    data.extend(b"\nCLOSE\n");
    data
}

/// `-dcert` and `-dkey`: a second certificate beside `-cert`, which the
/// client's signature algorithms choose between, in their order, whichever
/// of the two comes first, in both versions; and `-dcert_chain`.
#[test]
fn second_certificate() {
    let mut cases = Vec::new();
    let ec = "ecdsa_secp256r1_sha256";
    for version in ["-tls1_3", "-tls1_2"] {
        for (first, second) in [(ec, "ed25519"), ("ed25519", ec)] {
            for (name, sigalgs) in [
                ("default", &[][..]),
                (
                    "ed25519-first",
                    &["-sigalgs", "ed25519:ecdsa_secp256r1_sha256"],
                ),
                (
                    "ecdsa-first",
                    &["-sigalgs", "ecdsa_secp256r1_sha256:ed25519"],
                ),
            ] {
                let mut server = identity(first);
                server.extend(strings(&["-brief", version, "-dcert"]));
                server.extend([
                    fixture(&format!("self/{second}.pem")),
                    "-dkey".into(),
                    fixture(&format!("self/{second}.key")),
                ]);
                let mut client = strings(&["-brief"]);
                client.extend(strings(sigalgs));
                cases.push(Case::new(
                    &format!("dcert/{first}-then-{second}-{name}{version}"),
                    server,
                    client,
                    PING,
                ));
            }
        }
    }
    // A chain for the second certificate, which the client verifies.
    let mut server = identity("ed25519");
    server.extend(strings(&["-brief", "-tls1_3", "-dcert"]));
    server.extend([
        fixture("chain/leaf.pem"),
        "-dkey".into(),
        fixture("chain/leaf.key"),
        "-dcert_chain".into(),
        fixture("chain/intermediate.pem"),
    ]);
    let mut client = strings(&["-brief", "-sigalgs", "mldsa44"]);
    client.extend(strings(&["-verify_return_error", "-CAfile"]));
    client.push(fixture("chain/root.pem"));
    cases.push(Case::new("dcert/chain", server, client, PING));
    matrix("second_certificate", &cases);
}

/// `-servername` with a second certificate, and `-servername_fatal`: a
/// client that names another server is served the first certificate,
/// after a warning `unrecognized_name` in TLS 1.2 (none in TLS 1.3), or
/// refused with a fatal one; one that names the server, or none, is served
/// as before. In the full output the server says it sets up its second
/// context, and prints its servername callback's lines for each
/// ClientHello.
#[test]
fn servername_mismatch() {
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        for fatal in [false, true] {
            for (name, client_name) in [
                ("other", &["-servername", "other.example"][..]),
                ("same", &["-servername", "LOCALHOST"]),
                ("none", &["-noservername"]),
            ] {
                let mut server = identity("ecdsa_secp256r1_sha256");
                server.extend(strings(&["-brief", version, "-servername", "localhost"]));
                server.extend([
                    "-cert2".into(),
                    fixture("self/ed25519.pem"),
                    "-key2".into(),
                    fixture("self/ed25519.key"),
                ]);
                if fatal {
                    server.push("-servername_fatal".into());
                }
                let mut client = strings(&["-brief"]);
                client.extend(strings(client_name));
                let tag = if fatal { "fatal" } else { "warning" };
                cases.push(Case::new(
                    &format!("servername/{tag}-{name}{version}"),
                    server,
                    client,
                    PING,
                ));
            }
        }
    }
    // The full output: the second context's line as the server starts, and
    // the servername callback's lines for each ClientHello, twice after a
    // HelloRetryRequest.
    for (name, more, client_name) in [
        ("same", &[][..], &["-servername", "LOCALHOST"][..]),
        ("other", &[], &["-servername", "other.example"]),
        ("none", &[], &["-noservername"]),
        (
            "fatal-other",
            &["-servername_fatal"],
            &["-servername", "other.example"],
        ),
        (
            "retried",
            &["-groups", "P-384"],
            &["-servername", "localhost"],
        ),
    ] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-servername", "localhost", "-cert2"]));
        server.extend([
            fixture("self/ed25519.pem"),
            "-key2".into(),
            fixture("self/ed25519.key"),
        ]);
        server.extend(strings(more));
        let mut client = strings(&["-brief"]);
        client.extend(strings(client_name));
        cases.push(Case::new(
            &format!("servername/full-{name}"),
            server,
            client,
            PING,
        ));
    }
    matrix("servername_mismatch", &cases);
}

/// `-grease` (RFC 8701): the oracle's server and oxi-ssl's pass a greasing
/// client's values over, and print them as the oracle does (masked, as
/// each connection draws its own); and `-fallback_scsv` (RFC 7507), which
/// a server of TLS 1.3 refuses from a client of TLS 1.2 alone with
/// `inappropriate_fallback`, and a server of TLS 1.2 takes. 3.5.10 has no
/// `-grease`, so only the fallback cases run against it.
#[test]
fn grease_and_fallback_scsv() {
    let mut cases = Vec::new();
    for (version, pin) in [
        ("-tls1_3", ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
        ("-tls1_2", ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]),
    ] {
        for output in [&["-brief"][..], &[]] {
            let mut server = identity("ecdsa_secp256r1_sha256");
            server.extend(strings(&[version]));
            server.extend(strings(output));
            let mut client = trusting("ecdsa_secp256r1_sha256");
            client.extend(strings(&["-brief", "-grease"]));
            client.extend(strings(&pin));
            // The full output's cases share the server-output cases'
            // differences.
            let name = if output.is_empty() {
                format!("server-output-grease{version}")
            } else {
                format!("grease{version}")
            };
            cases.push(Case::new(&name, server, client, PING));
        }
    }
    // 3.5.10's client has no -grease.
    matrix_since("grease_and_fallback_scsv", &cases, Some((4, 0)));
    let mut cases = Vec::new();
    for (name, server_version) in [("refused", None), ("taken", Some("-tls1_2"))] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief"]));
        server.extend(server_version.map(String::from));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", "-tls1_2", "-fallback_scsv"]));
        cases.push(Case::new(
            &format!("fallback-scsv/{name}"),
            server,
            client,
            PING,
        ));
    }
    matrix("grease_and_fallback_scsv", &cases);
}

/// `-maxfraglen` (RFC 6066 §4), `-max_send_frag`, `-record_padding` (TLS
/// 1.3 alone pads), and the pipeline and buffer options, which change
/// nothing since OpenSSL 4.0 dropped pipelining, on both sides of each
/// version, with data cut into many records each way through `-rev`. The
/// records' sizes are the TLS library's tests' to check; these check that
/// each side takes what the other sends under each setting.
#[test]
fn record_settings() {
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        for (name, server_more, client_more) in [
            ("maxfraglen-512", &[][..], &["-maxfraglen", "512"][..]),
            ("maxfraglen-4096", &[], &["-maxfraglen", "4096"]),
            (
                "max_send_frag",
                &["-max_send_frag", "512"],
                &["-max_send_frag", "700"],
            ),
            (
                "padding",
                &["-record_padding", "512,100"],
                &["-record_padding", "1000"],
            ),
            (
                "pipelines",
                &[
                    "-split_send_frag",
                    "1000",
                    "-max_pipelines",
                    "4",
                    "-read_buf",
                    "100000",
                ],
                &["-split_send_frag", "512", "-max_pipelines", "32"],
            ),
        ] {
            let mut server = identity("ecdsa_secp256r1_sha256");
            server.extend(strings(&["-brief", "-rev", version]));
            server.extend(strings(server_more));
            let mut client = trusting("ecdsa_secp256r1_sha256");
            client.extend(strings(&["-brief", "-ign_eof"]));
            client.extend(strings(client_more));
            cases.push(Case::new(
                &format!("record/{name}{version}"),
                server,
                client,
                &record_lines(),
            ));
        }
        // The fragment length again on resumption: by -reconnect in TLS 1.2,
        // where 4.1.1's own client fails its second TLS 1.3 connection
        // (`tls_prepare_record_header_default:internal error`), and by a
        // session file written and read back.
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", "-rev", version]));
        if version == "-tls1_2" {
            let mut client = trusting("ecdsa_secp256r1_sha256");
            client.extend(strings(&[
                "-brief",
                "-ign_eof",
                "-maxfraglen",
                "512",
                "-reconnect",
            ]));
            let mut case = Case::new(
                "record/maxfraglen-512-reconnect-tls1_2",
                server.clone(),
                client,
                &record_lines(),
            );
            case.clients.truncate(1);
            cases.push(case.with_connections(6));
        }
        let pin = if version == "-tls1_3" {
            ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]
        } else {
            ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]
        };
        let resumed = |session: &[&str]| {
            let mut args = trusting("ecdsa_secp256r1_sha256");
            args.extend(strings(&["-brief", "-ign_eof", "-maxfraglen", "512"]));
            args.extend(strings(session));
            args.extend(strings(&pin));
            args
        };
        let mut first = Client::new(
            resumed(&["-sess_out", "maxfrag-session.pem"]),
            Some("maxfrag-session.pem"),
        );
        first.stdin = record_lines();
        let mut second = Client::new(resumed(&["-sess_in", "maxfrag-session.pem"]), None);
        second.stdin = record_lines();
        cases.push(Case {
            name: format!("record/maxfraglen-512-sess{version}"),
            server,
            clients: vec![first, second],
            both: true,
            listening: true,
        });
    }
    // 0-RTT data under a fragment length the resumed handshake agrees
    // again, and the records after it.
    let early = early_file().to_str().expect("utf-8").to_string();
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-brief", "-tls1_3", "-early_data"]));
    let pin = ["-ciphersuites", "TLS_AES_256_GCM_SHA384"];
    let mut first = trusting("ecdsa_secp256r1_sha256");
    first.extend(strings(&["-brief", "-maxfraglen", "512"]));
    first.extend(strings(&["-sess_out", "maxfrag-early.pem"]));
    first.extend(strings(&pin));
    let mut second = trusting("ecdsa_secp256r1_sha256");
    second.extend(strings(&[
        "-maxfraglen",
        "512",
        "-sess_in",
        "maxfrag-early.pem",
    ]));
    second.extend(strings(&[
        "-early_data",
        &early,
        "-sess_out",
        "maxfrag-early-2.pem",
    ]));
    second.extend(strings(&pin));
    let mut second = Client::new(second, Some("maxfrag-early-2.pem"));
    second.stdin = record_lines();
    cases.push(Case {
        name: "early/maxfraglen-512".to_string(),
        server,
        clients: vec![Client::new(first, Some("maxfrag-early.pem")), second],
        both: true,
        listening: true,
    });
    matrix("record_settings", &cases);
}

#[test]
fn full_output() {
    let mut cases = Vec::new();
    for (version, pin) in [
        ("-tls1_3", ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
        ("-tls1_2", ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]),
    ] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-www", version]));
        server.extend(strings(&pin));
        // The oracle's client prints a TLS 1.3 ticket and the page from two
        // buffers, which may break each other's lines, so these servers
        // send no tickets; the early/ cases print theirs with no page.
        if version == "-tls1_3" {
            server.extend(strings(&["-num_tickets", "0"]));
        }
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-ign_eof"]));
        client.extend(strings(&pin));
        cases.push(Case::new(
            &format!("full{version}"),
            server.clone(),
            client.clone(),
            b"GET / HTTP/1.0\r\n\r\n",
        ));
        // Client authentication: the CertificateRequest's lines.
        server.extend(strings(&["-Verify", "1", "-CAfile"]));
        server.push(fixture("self/ed25519.pem"));
        client.extend(identity("ed25519"));
        cases.push(Case::new(
            &format!("full-client-auth{version}"),
            server,
            client,
            b"GET / HTTP/1.0\r\n\r\n",
        ));
        // The server's full output without -www: the client's offer, the
        // suite, the client's data, and the counters.
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&[version]));
        server.extend(strings(&pin));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief"]));
        client.extend(strings(&pin));
        cases.push(Case::new(
            &format!("server-output{version}"),
            server,
            client,
            PING,
        ));
    }
    matrix("full_output", &cases);
}

/// `-keymatexport` and `-keymatexportlen` on both sides of a full output:
/// the RFC 5705 exporter in TLS 1.2, with no context as the oracle passes
/// none, and RFC 9846's in TLS 1.3, each side's block compared with the
/// oracle's and the two sides' keying material with each other; the
/// default length; an output longer than TLS 1.3's HKDF gives and a label
/// RFC 5705 reserves, for which neither prints the material; and an
/// empty label.
#[test]
fn keying_material_export() {
    let mut cases = Vec::new();
    let both = |label: &str, len: Option<&str>| -> Vec<String> {
        let mut args = strings(&["-keymatexport", label]);
        if let Some(len) = len {
            args.extend(strings(&["-keymatexportlen", len]));
        }
        args
    };
    for (version, pin) in [
        ("-tls1_3", ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
        ("-tls1_2", ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]),
    ] {
        let tag = version.trim_start_matches('-');
        for (name, label, len) in [
            ("label", "EXPERIMENTAL-oxi", Some("48")),
            ("default-length", "EXPERIMENTAL-oxi", None),
            ("too-long", "EXPERIMENTAL-oxi", Some("12241")),
            ("reserved", "client finished", Some("16")),
            ("empty-label", "", None),
        ] {
            let mut server = identity("ecdsa_secp256r1_sha256");
            server.extend(strings(&[version, "-num_tickets", "0"]));
            server.extend(strings(&pin));
            server.extend(both(label, len));
            let mut client = trusting("ecdsa_secp256r1_sha256");
            client.extend(strings(&pin));
            client.extend(both(label, len));
            cases.push(Case::new(
                &format!("keymatexport/{name}-{tag}"),
                server,
                client,
                PING,
            ));
        }
    }
    matrix("keying_material_export", &cases);
}

// --- OCSP stapling --------------------------------------------------------

/// A file of OCSP part 1's fixtures (`scripts/ocsp-fixtures.sh`): an
/// Ed25519 CA, `ca`, its leaves and intermediate, and a second CA, `ca2`.
fn ocsp_fixture(relative: &str) -> PathBuf {
    kat::vectors_dir().join("oracle/4.1.1/ocsp").join(relative)
}

fn read_fixture(relative: &str) -> Vec<u8> {
    let path = ocsp_fixture(relative);
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn certificate(relative: &str) -> oxi_ssl::x509::Certificate {
    oxi_ssl::x509::Certificate::from_pem(&read_fixture(relative)).expect("a certificate")
}

fn private_key(relative: &str) -> oxi_ssl::pkcs::PrivateKey {
    oxi_ssl::pkcs::PrivateKey::from_pem(&read_fixture(relative)).expect("a key")
}

/// What the stapling cases staple and serve, made fresh in `dir` for each
/// run of the test, so every response is current: signed by the fixtures'
/// keys, dated around `now`, and the same bytes in all three runs of a
/// case.
struct StapleFiles {
    dir: PathBuf,
}

impl StapleFiles {
    fn path(&self, name: &str) -> String {
        self.dir
            .join(name)
            .to_str()
            .expect("utf-8 path")
            .to_string()
    }

    fn make(dir: &Path) -> Self {
        use oxi_ssl::asn1::DateTime;
        use oxi_ssl::hash::Algorithm as Digest;
        use oxi_ssl::ocsp::{
            BasicResponseBuilder, CertId, CertStatus, OcspResponse, ResponderId, RevocationReason,
            SingleResponse, default_signature_algorithm,
        };
        use oxi_ssl::x509::{
            AccessDescription, Algorithm, AuthorityInfoAccess, CertificateBuilder, Extension,
            GeneralName, SerialNumber, Validity, date_time_from_unix,
        };
        fs::create_dir_all(dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let at = |offset: i64| {
            date_time_from_unix(i64::try_from(now).expect("fits") + offset).expect("a time")
        };
        let day = 86_400;
        let ca = certificate("certs/ca.pem");
        let ca_key = private_key("keys/ca.pem");
        let int = certificate("certs/int.pem");
        let int_key = private_key("keys/int.pem");
        let write = |name: &str, bytes: &[u8]| {
            fs::write(dir.join(name), bytes).unwrap_or_else(|err| panic!("{name}: {err}"));
        };
        let respond = |signer: &oxi_ssl::x509::Certificate,
                       key: &oxi_ssl::pkcs::PrivateKey,
                       subject: &oxi_ssl::x509::Certificate,
                       issuer: &oxi_ssl::x509::Certificate,
                       status: CertStatus,
                       window: (i64, i64),
                       with_certificate: bool| {
            let id = CertId::for_certificate(Digest::Sha1, subject, issuer).expect("id");
            let single =
                SingleResponse::new(id, status, at(window.0)).with_next_update(at(window.1));
            let mut builder =
                BasicResponseBuilder::new(ResponderId::of(signer, false).expect("id"), at(-3600))
                    .response(single);
            if with_certificate {
                builder = builder.certificate(signer.clone());
            }
            let algorithm = default_signature_algorithm(key, None).expect("algorithm");
            OcspResponse::successful(builder.sign_deterministic(key, &algorithm).expect("signs"))
                .into_der()
        };
        let leaf = certificate("certs/leaf16.pem");
        let window = (-3600, 7 * day);
        let revoked = CertStatus::Revoked {
            time: DateTime::new(2026, 3, 1, 0, 0, 0).expect("a time"),
            reason: Some(RevocationReason::from_code(1)),
        };
        for (name, status, window, with_certificate) in [
            ("good.der", CertStatus::Good, window, true),
            ("plain.der", CertStatus::Good, window, false),
            ("revoked.der", revoked, window, false),
            ("unknown.der", CertStatus::Unknown, window, false),
            ("expired.der", CertStatus::Good, (-30 * day, -day), false),
        ] {
            write(
                name,
                &respond(&ca, &ca_key, &leaf, &ca, status, window, with_certificate),
            );
        }
        // Signed by a CA that did not issue the leaf.
        let ca2 = certificate("certs/ca2.pem");
        write(
            "wrongkey.der",
            &respond(
                &ca2,
                &private_key("keys/ca2.pem"),
                &leaf,
                &ca,
                CertStatus::Good,
                window,
                true,
            ),
        );
        let leaf_int = certificate("certs/leaf-int.pem");
        write(
            "leaf-int.der",
            &respond(
                &int,
                &int_key,
                &leaf_int,
                &int,
                CertStatus::Good,
                window,
                false,
            ),
        );
        write(
            "int.der",
            &respond(&ca, &ca_key, &int, &ca, CertStatus::Good, window, false),
        );
        // Good statuses signed by certificates that chain to `ca` but may
        // not sign them: for leaf16, the leaf itself, `noeku`, which `ca`
        // issued without id-kp-OCSPSigning, and `int`, which did not issue
        // leaf16; for `int`, `int-resp`, which `int` delegated, not `ca`.
        for (name, signer, subject, issuer) in [
            ("leaf-self-signed.der", "leaf16", &leaf, &ca),
            ("noeku.der", "noeku", &leaf, &ca),
            ("int-signed.der", "int", &leaf, &ca),
            ("int-by-int-resp.der", "int-resp", &int, &ca),
            ("leaf-int-by-int-resp.der", "int-resp", &leaf_int, &int),
        ] {
            write(
                name,
                &respond(
                    &certificate(&format!("certs/{signer}.pem")),
                    &private_key(&format!("keys/{signer}.pem")),
                    subject,
                    issuer,
                    CertStatus::Good,
                    window,
                    true,
                ),
            );
        }
        // OCSPResponse { responseStatus tryLater }, and bytes that are none.
        write("trylater.der", &[0x30, 0x03, 0x0a, 0x01, 0x03]);
        write("garbage.der", b"garbage!");
        // A leaf whose authority information access names a responder
        // that listens nowhere.
        let key = oxi_ssl::pkcs::PrivateKey::from(oxi_ssl::pkey::ed25519::SigningKey::from_seed(
            &[0x51; 32],
        ));
        // And one whose URL no HTTP client takes.
        for (file, uri, serial) in [
            ("aia.pem", "http://127.0.0.1:1/", 0x61),
            ("aia-ftp.pem", "ftp://127.0.0.1/x", 0x62),
        ] {
            let aia = AuthorityInfoAccess(vec![AccessDescription {
                method: AuthorityInfoAccess::OCSP,
                location: GeneralName::Uri(uri.into()),
            }]);
            let validity = Validity::new(
                DateTime::new(2026, 1, 1, 0, 0, 0).expect("a time"),
                DateTime::new(2036, 1, 1, 0, 0, 0).expect("a time"),
            );
            let name = oxi_ssl::x509::Name::from_attributes([(
                oxi_ssl::x509::name::attribute::COMMON_NAME,
                oxi_ssl::x509::AttributeValue::Utf8("leaf-aia".into()),
            )]);
            let with_aia = CertificateBuilder::new(
                SerialNumber::from(serial),
                ca.subject().clone(),
                validity,
                name,
                &key.public_key(),
            )
            .extension(Extension::from_value(false, &aia))
            .sign_deterministic(
                &ca_key,
                Algorithm::for_key(ca_key.algorithm(), None).expect("an algorithm"),
            )
            .expect("signs");
            write(file, with_aia.to_pem().as_bytes());
        }
        write("aia.key", key.to_pem().as_bytes());
        Self {
            dir: dir.to_path_buf(),
        }
    }
}

/// A POST's request line and body.
type Post = (String, Vec<u8>);

/// An HTTP responder for the `-status` cases that answers every request
/// with one response, or, `silent`, reads nothing and answers nothing,
/// keeping each connection open, until dropped. It keeps the requests'
/// request lines and bodies.
struct Responder {
    port: u16,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    requests: std::sync::Arc<Mutex<Vec<Post>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Responder {
    fn start(response: Option<Vec<u8>>) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("an address").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (stopping, kept) = (stop.clone(), requests.clone());
        let thread = thread::spawn(move || {
            let mut held = Vec::new();
            while !stopping.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let Some(response) = &response else {
                    held.push(stream);
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                if let Some(request) = read_post(&mut stream) {
                    kept.lock().expect("lock").push(request);
                }
                let head = format!(
                    "HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\n\r\n",
                    response.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(response);
            }
        });
        Self {
            port,
            stop,
            requests,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/ocsp", self.port)
    }

    fn requests(&self) -> Vec<Post> {
        self.requests.lock().expect("lock").clone()
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The request line and body of one HTTP POST, the body by its
/// `Content-Length`.
fn read_post(stream: &mut TcpStream) -> Option<Post> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 || stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let line = head.lines().next().unwrap_or_default().to_string();
    let length: usize = head
        .to_ascii_lowercase()
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))?
        .trim()
        .parse()
        .ok()?;
    let mut body = vec![0; length.min(1 << 20)];
    stream.read_exact(&mut body).ok()?;
    Some((line, body))
}

/// The suite each version's stapling cases pin, as `full_output` pins
/// it, for an Ed25519 certificate.
fn staple_pin(version: &str) -> [&'static str; 2] {
    if version == "-tls1_3" {
        ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]
    } else {
        ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]
    }
}

/// The server options of the stapling cases: OCSP part 1's `leaf16`,
/// which `ca` issued. A TLS 1.3 server sends no tickets, which the
/// oracle's client may or may not stay to read.
fn staple_server(version: &str, more: &[String]) -> Vec<String> {
    let mut server = vec![
        "-cert".into(),
        ocsp_fixture("certs/leaf16.pem")
            .to_str()
            .expect("utf-8")
            .into(),
        "-key".into(),
        ocsp_fixture("keys/leaf16.pem")
            .to_str()
            .expect("utf-8")
            .into(),
    ];
    server.extend(staple_version(version));
    server.extend_from_slice(more);
    server
}

/// The version and suite options of a stapling server.
fn staple_version(version: &str) -> Vec<String> {
    let mut options = strings(&[version]);
    options.extend(strings(&staple_pin(version)));
    if version == "-tls1_3" {
        options.extend(strings(&["-num_tickets", "0"]));
    }
    options
}

/// The client options of the stapling cases: full output, trusting `ca`.
/// The server sets the version: a client of both offers a session ID,
/// which a TLS 1.2 server counts as a cache miss, as both binaries count
/// one.
fn staple_client(version: &str, more: &[&str]) -> Vec<String> {
    let mut client = vec![
        "-CAfile".into(),
        ocsp_fixture("certs/ca.pem").to_str().expect("utf-8").into(),
    ];
    client.extend(strings(&staple_pin(version)));
    client.extend(strings(more));
    client
}

#[test]
fn ocsp_stapling() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "cli_s_client_server/stapling-{}",
        std::process::id()
    ));
    let files = StapleFiles::make(&dir);
    let file = |name: &str| vec!["-status_file".to_string(), files.path(name)];
    let good = fs::read(files.path("good.der")).expect("good.der");
    let responder = Responder::start(Some(good.clone()));
    let silent = Responder::start(None);
    // A proxy, which answers as the responder it is asked to reach would.
    let proxy = Responder::start(Some(good));
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        // What the client prints of each response, stapled from a file.
        for name in [
            "good", "plain", "revoked", "unknown", "expired", "wrongkey", "trylater",
        ] {
            cases.push(Case::new(
                &format!("staple/{name}{version}"),
                staple_server(version, &file(&format!("{name}.der"))),
                staple_client(version, &["-status"]),
                PING,
            ));
        }
        // A response for another certificate (leaf-int, of the same serial
        // number under another issuer), which neither server staples.
        cases.push(Case::new(
            &format!("staple/other-certificate{version}"),
            staple_server(version, &file("leaf-int.der")),
            staple_client(version, &["-status"]),
            PING,
        ));
        // None stapled, one not asked for, and no output under -brief.
        cases.push(Case::new(
            &format!("staple/absent{version}"),
            staple_server(version, &[]),
            staple_client(version, &["-status"]),
            PING,
        ));
        cases.push(Case::new(
            &format!("staple/unasked{version}"),
            staple_server(version, &file("good.der")),
            staple_client(version, &[]),
            PING,
        ));
        cases.push(Case::new(
            &format!("staple/brief{version}"),
            staple_server(version, &file("good.der")),
            staple_client(version, &["-status", "-brief"]),
            PING,
        ));
        // -status_file that does not open or holds no response, and what
        // -status_verbose prints.
        for (name, options) in [
            ("missing", file("missing.der")),
            ("garbage", file("garbage.der")),
            (
                "verbose",
                [file("good.der"), strings(&["-status_verbose"])].concat(),
            ),
            (
                "verbose-missing",
                [file("missing.der"), strings(&["-status_verbose"])].concat(),
            ),
        ] {
            cases.push(Case::new(
                &format!("staple/{name}{version}"),
                staple_server(version, &options),
                staple_client(version, &["-status"]),
                PING,
            ));
        }
        // -status: asked of the responder for each handshake.
        let ca = ocsp_fixture("certs/ca.pem")
            .to_str()
            .expect("utf-8")
            .to_string();
        let url = responder.url();
        let silent_url = silent.url();
        for (name, options) in [
            (
                "fetch",
                vec!["-status_verbose", "-status_url", &url, "-CAfile", &ca],
            ),
            (
                "fetch-quiet",
                vec!["-status", "-status_url", &url, "-CAfile", &ca],
            ),
            (
                "fetch-no-issuer",
                vec!["-status_verbose", "-status_url", &url],
            ),
            ("fetch-no-url", vec!["-status_verbose", "-CAfile", &ca]),
            (
                "fetch-refused",
                vec![
                    "-status_verbose",
                    "-status_url",
                    "http://127.0.0.1:1/",
                    "-CAfile",
                    &ca,
                ],
            ),
            (
                "fetch-timeout",
                vec![
                    "-status_verbose",
                    "-status_url",
                    &silent_url,
                    "-status_timeout",
                    "1",
                    "-CAfile",
                    &ca,
                ],
            ),
        ] {
            cases.push(Case::new(
                &format!("staple/{name}{version}"),
                staple_server(version, &strings(&options)),
                staple_client(version, &["-status"]),
                PING,
            ));
        }
        // -proxy: a responder no resolver knows, reached through the proxy;
        // and -no_proxy, which names the responder's host, past a proxy that
        // does not listen.
        let proxy_at = format!("127.0.0.1:{}", proxy.port);
        let user_proxy = format!("http://user:pass@{proxy_at}/path?query");
        for (name, options) in [
            (
                "fetch-proxy",
                vec![
                    "-status_verbose",
                    "-status_url",
                    "http://ocsp.invalid/ocsp",
                    "-proxy",
                    &proxy_at,
                    "-CAfile",
                    &ca,
                ],
            ),
            (
                "fetch-proxy-url",
                vec![
                    "-status_verbose",
                    "-status_url",
                    "http://ocsp.invalid:8080/ocsp",
                    "-proxy",
                    &user_proxy,
                    "-CAfile",
                    &ca,
                ],
            ),
            (
                "fetch-no-proxy",
                vec![
                    "-status_verbose",
                    "-status_url",
                    &url,
                    "-proxy",
                    "127.0.0.1:1",
                    "-no_proxy",
                    "example.com,127.0.0.1",
                    "-CAfile",
                    &ca,
                ],
            ),
        ] {
            cases.push(Case::new(
                &format!("staple/{name}{version}"),
                staple_server(version, &strings(&options)),
                staple_client(version, &["-status"]),
                PING,
            ));
        }
        for (name, certificate) in [("fetch-aia", "aia.pem"), ("fetch-aia-ftp", "aia-ftp.pem")] {
            let mut aia = vec![
                "-cert".to_string(),
                files.path(certificate),
                "-key".into(),
                files.path("aia.key"),
            ];
            aia.extend(staple_version(version));
            aia.extend(strings(&["-status_verbose", "-CAfile", &ca]));
            cases.push(Case::new(
                &format!("staple/{name}{version}"),
                aia,
                staple_client(version, &["-status"]),
                PING,
            ));
        }
    }
    matrix("ocsp_stapling", &cases);
    if oracles().is_empty() {
        return;
    }
    // Each server asked for leaf16's status by its SHA-1 CertID alone,
    // with no nonce and no extension, so the requests are the same bytes.
    let requests = responder.requests();
    assert!(!requests.is_empty(), "no request reached the responder");
    assert!(
        requests.iter().all(|request| *request == requests[0]),
        "the servers' requests differ"
    );
    // Through a proxy the request line names the responder in full, the
    // port too, whatever the proxy's URL holds beside its host and port.
    let proxied = proxy.requests();
    let (mut lines, bodies): (Vec<String>, Vec<Vec<u8>>) = proxied.into_iter().unzip();
    assert!(
        bodies.iter().all(|body| *body == requests[0].1),
        "the proxied requests differ"
    );
    lines.sort();
    lines.dedup();
    assert_eq!(
        lines,
        [
            "POST http://ocsp.invalid:80/ocsp HTTP/1.0",
            "POST http://ocsp.invalid:8080/ocsp HTTP/1.0",
        ]
    );
}

/// The options 4.1.1 has and 3.5.10 lacks: the client's `-ocsp_check_leaf`
/// and `-ocsp_check_all`, which require a verified good status before the
/// path's own steps, and the server's `-status_all`, which staples a
/// response to each certificate of a TLS 1.3 chain.
#[test]
fn ocsp_stapling_checks() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "cli_s_client_server/stapling-checks-{}",
        std::process::id()
    ));
    let files = StapleFiles::make(&dir);
    let file = |name: &str| vec!["-status_file".to_string(), files.path(name)];
    let mut cases = Vec::new();
    for version in ["-tls1_3", "-tls1_2"] {
        for name in [
            "good", "plain", "revoked", "unknown", "expired", "wrongkey", "trylater",
        ] {
            cases.push(Case::new(
                &format!("staple-check/{name}{version}"),
                staple_server(version, &file(&format!("{name}.der"))),
                staple_client(version, &["-ocsp_check_leaf"]),
                PING,
            ));
        }
        cases.push(Case::new(
            &format!("staple-check/absent{version}"),
            staple_server(version, &[]),
            staple_client(version, &["-ocsp_check_leaf"]),
            PING,
        ));
        // Good statuses whose signer chains to `ca` but is not leaf16's
        // responder, so only the responder's authorization refuses them.
        // TLS 1.2's check fails before any status comes.
        if version == "-tls1_3" {
            for name in ["leaf-self-signed", "noeku", "int-signed"] {
                cases.push(Case::new(
                    &format!("staple-check/{name}{version}"),
                    staple_server(version, &file(&format!("{name}.der"))),
                    staple_client(version, &["-ocsp_check_leaf"]),
                    PING,
                ));
            }
        }
        // The full summary of a handshake the client ends at the
        // Certificate: the chain it refused and, in TLS 1.2, no suite.
        for name in ["good", "revoked"] {
            cases.push(Case::new(
                &format!("staple-check/{name}-return-error{version}"),
                staple_server(version, &file(&format!("{name}.der"))),
                staple_client(version, &["-ocsp_check_leaf", "-verify_return_error"]),
                PING,
            ));
        }
        // A chain under `int`: the leaf's response from `int`, `int`'s from
        // `ca`.
        let chain = |more: &[String]| {
            let mut server = vec![
                "-cert".to_string(),
                ocsp_fixture("certs/leaf-int.pem")
                    .to_str()
                    .expect("utf-8")
                    .into(),
                "-key".into(),
                ocsp_fixture("keys/leaf-int.pem")
                    .to_str()
                    .expect("utf-8")
                    .into(),
                "-cert_chain".into(),
                ocsp_fixture("certs/int.pem")
                    .to_str()
                    .expect("utf-8")
                    .into(),
            ];
            server.extend(staple_version(version));
            server.extend_from_slice(more);
            server
        };
        let both = [
            strings(&["-status_all"]),
            file("leaf-int.der"),
            file("int.der"),
        ]
        .concat();
        let reversed = [
            strings(&["-status_all"]),
            file("int.der"),
            file("leaf-int.der"),
        ]
        .concat();
        let leaf_second = [file("int.der"), file("leaf-int.der")].concat();
        // `int`'s status signed by `int-resp`, a responder `int` delegated:
        // only `ca` or its own responder may sign it.
        let delegated_by_int = [
            strings(&["-status_all"]),
            file("leaf-int-by-int-resp.der"),
            file("int-by-int-resp.der"),
        ]
        .concat();
        if version == "-tls1_3" {
            cases.push(Case::new(
                &format!("staple-check/all-int-by-int-resp{version}"),
                chain(&delegated_by_int),
                staple_client(version, &["-ocsp_check_all"]),
                PING,
            ));
        }
        for (name, server, client) in [
            ("all-reversed", reversed, "-status"),
            ("leaf-second", leaf_second, "-status"),
            ("all-both", both.clone(), "-ocsp_check_all"),
            ("all-leaf", file("leaf-int.der"), "-ocsp_check_all"),
            ("all-none", Vec::new(), "-ocsp_check_all"),
            ("leaf-of-chain", file("leaf-int.der"), "-ocsp_check_leaf"),
            ("all-printed", both.clone(), "-status"),
            (
                "all-verbose",
                [both.clone(), strings(&["-status_verbose"])].concat(),
                "-status",
            ),
        ] {
            cases.push(Case::new(
                &format!("staple-check/{name}{version}"),
                chain(&server),
                staple_client(version, &[client]),
                PING,
            ));
        }
    }
    matrix_since("ocsp_stapling_checks", &cases, Some((3, 6)));
}

/// Staples the same bytes to every certificate, read or not.
struct RawStaple(Vec<u8>);

impl oxi_ssl::tls::OcspStapler for RawStaple {
    fn ocsp_responses(
        &self,
        chain: &[oxi_ssl::x509::Certificate],
        _version: oxi_ssl::tls::ProtocolVersion,
    ) -> Vec<Option<Vec<u8>>> {
        vec![Some(self.0.clone()); chain.len()]
    }
}

/// The first connection `listener` takes within [`START`], blocking, or
/// `None` when none comes.
fn accept_in_time(listener: &TcpListener) -> Option<TcpStream> {
    listener.set_nonblocking(true).ok()?;
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream.set_nonblocking(false).ok().map(|()| stream),
            Err(_) if start.elapsed() < START => thread::sleep(Duration::from_millis(10)),
            Err(_) => return None,
        }
    }
}

/// A TLS server of the library on `listener` that staples `staple` and
/// serves one connection, as far as its peer takes it, under a deadline.
fn library_server(
    listener: TcpListener,
    version: oxi_ssl::tls::ProtocolVersion,
    staple: Vec<u8>,
) -> thread::JoinHandle<()> {
    use oxi_ssl::tls::{CertifiedKey, ServerConfig};
    let certified = CertifiedKey::new(
        vec![certificate("certs/leaf16.pem")],
        private_key("keys/leaf16.pem"),
    )
    .expect("a certified key");
    let config = ServerConfig::builder(vec![certified])
        .protocol_versions(&[version])
        .num_tickets(0)
        .ocsp_stapler(std::sync::Arc::new(RawStaple(staple)))
        .build()
        .expect("a server");
    serve_once(listener, std::sync::Arc::new(config))
}

/// A TLS server of the library on `listener` with `config`, serving one
/// connection, as far as its peer takes it, under a deadline.
fn serve_once(
    listener: TcpListener,
    config: std::sync::Arc<oxi_ssl::tls::ServerConfig>,
) -> thread::JoinHandle<()> {
    use oxi_ssl::tls::{Connection, UnixTime};
    thread::spawn(move || {
        let Some(mut socket) = accept_in_time(&listener) else {
            return;
        };
        let _ = socket.set_read_timeout(Some(Duration::from_secs(10)));
        let mut connection = Connection::server(config, Box::new(oxi_ssl::rand::SystemRng));
        let start = Instant::now();
        let mut buffer = vec![0u8; 1 << 16];
        while start.elapsed() < DEADLINE {
            let output = connection.take_output();
            if !output.is_empty() && socket.write_all(&output).is_err() {
                return;
            }
            if connection.error().is_some() {
                return;
            }
            let read = match socket.read(&mut buffer) {
                Ok(0) | Err(_) => return,
                Ok(read) => read,
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            if connection.receive(&buffer[..read], UnixTime(now)).is_err() {
                let _ = socket.write_all(&connection.take_output());
                return;
            }
        }
    })
}

/// A proxy that keeps every byte the client sends; `asking`, adds an OCSP
/// `status_request` to the ClientHello it passes on, so that the server
/// staples a response the client did not ask for; and with `status`,
/// replaces the response of the server's TLS 1.2 CertificateStatus, which
/// a server of the library or OpenSSL sends only when it parses.
fn proxy(
    listener: TcpListener,
    server: u16,
    asking: bool,
    status: Option<Vec<u8>>,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let Some(mut client) = accept_in_time(&listener) else {
            return Vec::new();
        };
        let Ok(mut server) = TcpStream::connect(("127.0.0.1", server)) else {
            return Vec::new();
        };
        let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = server.set_read_timeout(Some(Duration::from_millis(200)));
        let mut sent = Vec::new();
        let mut header = [0u8; 5];
        if client.read_exact(&mut header).is_err() {
            return sent;
        }
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        if client.read_exact(&mut body).is_err() {
            return sent;
        }
        let hello = if asking {
            with_status_request(&body)
        } else {
            body
        };
        let mut record = header[..3].to_vec();
        record.extend(u16::try_from(hello.len()).expect("fits").to_be_bytes());
        record.extend(&hello);
        let _ = server.write_all(&record);
        let _ = client.set_read_timeout(Some(Duration::from_millis(200)));
        let start = Instant::now();
        let mut buffer = vec![0u8; 1 << 16];
        let (mut client_open, mut server_open) = (true, true);
        // The server's bytes, held record by record while a
        // CertificateStatus may still come.
        let mut held: Option<Vec<u8>> = status.is_some().then(Vec::new);
        while (client_open || server_open) && start.elapsed() < Duration::from_secs(20) {
            match server.read(&mut buffer) {
                Ok(0) => server_open = false,
                Ok(read) => match held.as_mut() {
                    Some(pending) => {
                        pending.extend_from_slice(&buffer[..read]);
                        let (out, done) =
                            replace_status(pending, status.as_deref().unwrap_or_default());
                        let _ = client.write_all(&out);
                        if done {
                            let rest = std::mem::take(pending);
                            let _ = client.write_all(&rest);
                            held = None;
                        }
                    }
                    None => {
                        let _ = client.write_all(&buffer[..read]);
                    }
                },
                Err(_) => {}
            }
            match client.read(&mut buffer) {
                Ok(0) => client_open = false,
                Ok(read) => {
                    sent.extend_from_slice(&buffer[..read]);
                    let _ = server.write_all(&buffer[..read]);
                }
                Err(_) => {}
            }
        }
        sent
    })
}

/// Takes each whole record off the front of `pending` and gives it back,
/// a CertificateStatus record rewritten to carry `response`; and whether
/// that record has gone by.
fn replace_status(pending: &mut Vec<u8>, response: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    while pending.len() >= 5 {
        let length = usize::from(u16::from_be_bytes([pending[3], pending[4]]));
        if pending.len() < 5 + length {
            break;
        }
        let record: Vec<u8> = pending.drain(..5 + length).collect();
        if record[0] == 22 && record.get(5) == Some(&22) {
            let mut body = vec![1];
            body.extend(&u32::try_from(response.len()).expect("fits").to_be_bytes()[1..]);
            body.extend_from_slice(response);
            let mut message = vec![22];
            message.extend(&u32::try_from(body.len()).expect("fits").to_be_bytes()[1..]);
            message.extend(body);
            // In records of at most 2^14 bytes, as a server writes them.
            for piece in message.chunks(1 << 14) {
                out.extend(&record[..3]);
                out.extend(u16::try_from(piece.len()).expect("fits").to_be_bytes());
                out.extend(piece);
            }
            return (out, true);
        }
        out.extend(record);
    }
    (out, false)
}

/// A ClientHello message with `status_request` (OCSP, empty) added to its
/// extensions, its lengths fixed.
fn with_status_request(message: &[u8]) -> Vec<u8> {
    let at = |offset: usize| usize::from(message[offset]);
    let mut cursor = 4 + 2 + 32;
    cursor += 1 + at(cursor);
    cursor += 2 + (at(cursor) << 8 | at(cursor + 1));
    cursor += 1 + at(cursor);
    let extensions_at = cursor;
    let length = at(cursor) << 8 | at(cursor + 1);
    let added: [u8; 9] = [0, 5, 0, 5, 1, 0, 0, 0, 0];
    let mut out = message.to_vec();
    out.splice(
        extensions_at + 2 + length..extensions_at + 2 + length,
        added,
    );
    let length = u16::try_from(length + added.len()).expect("fits");
    out[extensions_at..extensions_at + 2].copy_from_slice(&length.to_be_bytes());
    let body = u32::try_from(out.len() - 4).expect("fits").to_be_bytes();
    out[1..4].copy_from_slice(&body[1..]);
    out
}

/// The description of the last alert record in `bytes`, sent in the clear.
fn last_alert(bytes: &[u8]) -> Option<u8> {
    let mut found = None;
    let mut rest = bytes;
    while rest.len() >= 5 {
        let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        let Some(fragment) = rest.get(5..5 + length) else {
            break;
        };
        if rest[0] == 21 && fragment.len() == 2 {
            found = Some(fragment[1]);
        }
        rest = &rest[5 + length..];
    }
    found
}

/// What one client printed and sent against a hostile server.
#[derive(Debug, PartialEq, Eq)]
struct HostileRun {
    code: i32,
    /// The OCSP block of stdout, masked as the matrix masks stdout.
    block: String,
    /// The alert the client sent in the clear, if any.
    alert: Option<u8>,
    /// Stderr's last line, for the report alone.
    last_error: String,
}

/// Runs `client` with `args` against a library server that staples
/// `staple` in `version`, behind the asking proxy when `unasked`.
fn hostile_run(
    client: &Path,
    version: oxi_ssl::tls::ProtocolVersion,
    staple: &[u8],
    args: &[&str],
    unasked: bool,
    rewrite: Option<&[u8]>,
) -> HostileRun {
    let server = TcpListener::bind("127.0.0.1:0").expect("binds");
    let server_port = server.local_addr().expect("an address").port();
    let serving = library_server(server, version, staple.to_vec());
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let port = listener.local_addr().expect("an address").port();
    let proxy = proxy(listener, server_port, unasked, rewrite.map(<[u8]>::to_vec));
    let mut command = command(client);
    command
        .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
        .args(["-CAfile"])
        .arg(ocsp_fixture("certs/ca.pem"))
        .args(args);
    let (code, out, err) = Process::client(&mut command, PING.to_vec(), None).finish();
    let sent = proxy.join().unwrap_or_default();
    let _ = serving.join();
    let text = String::from_utf8_lossy(&out);
    let block = text
        .lines()
        .skip_while(|line| !line.starts_with("OCSP response"))
        .take_while(|line| *line != "---")
        .map(|line| mask(line) + "\n")
        .collect();
    let last_error = String::from_utf8_lossy(&err)
        .lines()
        .rfind(|line| !line.is_empty())
        .unwrap_or_default()
        .to_string();
    HostileRun {
        code,
        block,
        alert: last_alert(&sent),
        last_error,
    }
}

/// Hostile staples, oxi-ssl's client against each oracle's, served by the
/// library through a proxy: a TLS 1.2 CertificateStatus whose bytes are no
/// OCSP response, at both oracles' 16 KiB limit and one byte past it (the
/// proxy rewrites them in, as no server of either sends them); a TLS 1.3
/// response of 60,000 bytes; a TLS 1.2 response the client did not ask
/// for; and two controls through the proxy. In TLS 1.3 the alerts are not
/// compared: the library's client protects them.
#[test]
fn hostile_staples() {
    use oxi_ssl::tls::ProtocolVersion::{Tls12, Tls13};
    let found = oracles();
    if found.is_empty() {
        eprintln!("SKIP hostile_staples: no `openssl` oracle");
        return;
    }
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ours = oxi_ssl();
    let good = {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "cli_s_client_server/hostile-{}",
            std::process::id()
        ));
        let files = StapleFiles::make(&dir);
        fs::read(files.path("good.der")).expect("good.der")
    };
    let try_later: &[u8] = &[0x30, 0x03, 0x0a, 0x01, 0x03];
    let limit = vec![0x30; (1 << 14) - 4];
    let past = vec![0x30; (1 << 14) - 3];
    // A response the server staples: tryLater, padded with responseBytes
    // of an unknown type to 60,000 bytes.
    let large = {
        let mut padding = vec![0x06, 0x03, 0x2a, 0x03, 0x04, 0x04, 0x82];
        let fill = 60_000 - 25;
        padding.extend(u16::try_from(fill).expect("fits").to_be_bytes());
        padding.extend(vec![0x55; fill]);
        let mut bytes = vec![0x30, 0x82];
        bytes.extend(u16::try_from(padding.len()).expect("fits").to_be_bytes());
        bytes.extend(padding);
        let mut explicit = vec![0xa0, 0x82];
        explicit.extend(u16::try_from(bytes.len()).expect("fits").to_be_bytes());
        explicit.extend(bytes);
        let mut fields = vec![0x0a, 0x01, 0x03];
        fields.extend(explicit);
        let mut response = vec![0x30, 0x82];
        response.extend(u16::try_from(fields.len()).expect("fits").to_be_bytes());
        response.extend(fields);
        response
    };
    type Hostile<'a> = (
        &'a str,
        oxi_ssl::tls::ProtocolVersion,
        &'a [u8],
        &'a [&'a str],
        bool,
        Option<&'a [u8]>,
    );
    let cases: [Hostile<'_>; 7] = [
        (
            "garbage-tls1_2",
            Tls12,
            try_later,
            &["-status"],
            false,
            Some(b"garbage!"),
        ),
        (
            "limit-tls1_2",
            Tls12,
            try_later,
            &["-status"],
            false,
            Some(&limit),
        ),
        (
            "past-limit-tls1_2",
            Tls12,
            try_later,
            &["-status"],
            false,
            Some(&past),
        ),
        ("large-tls1_3", Tls13, &large, &["-status"], false, None),
        ("unasked-tls1_2", Tls12, &good, &[], true, None),
        (
            "asked-through-proxy-tls1_2",
            Tls12,
            &good,
            &["-status"],
            true,
            None,
        ),
        (
            "good-through-proxy-tls1_2",
            Tls12,
            &good,
            &["-status"],
            false,
            None,
        ),
    ];
    let mut differ = Vec::new();
    for oracle in &found {
        let strict = oracle.at_least(4, 1);
        for (name, version, staple, args, unasked, rewrite) in &cases {
            let reference = hostile_run(&oracle.path, *version, staple, args, *unasked, *rewrite);
            let run = hostile_run(ours, *version, staple, args, *unasked, *rewrite);
            eprintln!(
                "hostile_staples {} {name}: oracle exit {} alert {:?}, oxi-ssl exit {} alert {:?}",
                oracle.version, reference.code, reference.alert, run.code, run.alert
            );
            // The library's client protects an alert after the ServerHello
            // in TLS 1.3, where the oracle's sends it in the clear, so the
            // alert is compared in TLS 1.2 alone.
            let alerts = *version == Tls13 || run.alert == reference.alert;
            let same =
                run.code == reference.code && alerts && (!strict || run.block == reference.block);
            if !same {
                eprintln!(
                    "  oracle: {}\n{}  oxi-ssl: {}\n{}",
                    reference.last_error, reference.block, run.last_error, run.block
                );
                differ.push(format!("{} {name}", oracle.version));
            }
        }
    }
    assert!(differ.is_empty(), "hostile staples differ: {differ:?}");
}

/// The `SSL_CONF` settings ADR 0012 places in 1.0, and the console
/// options, in both roles against every oracle: whose order picks the
/// suite, the group and the scheme (`-serverpref`), ChaCha20 for a client
/// that puts it first (`-prioritize_chacha`), the schemes a
/// CertificateRequest names (`-client_sigalgs`), the CA names it carries
/// and `-no_ca_names`, `-no_dhe`'s line, `-no_resume_ephemeral` under
/// `-reconnect`, `-nbio` on both sides, and `-prexit`, `-no-interactive`
/// and `-adv` on the client.
#[test]
fn server_preference_and_the_settings_of_adr_0012() {
    let mut cases = Vec::new();
    let suites13 = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
    let chacha_first = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256";
    let aes_first = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
    let suites12 =
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305";
    let chacha_first12 =
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256";
    for (name, flags, offered, version) in [
        ("prefer/13-client-order", &[][..], chacha_first, "-tls1_3"),
        (
            "prefer/13-server-order",
            &["-serverpref"][..],
            chacha_first,
            "-tls1_3",
        ),
        (
            "prefer/13-chacha-first",
            &["-serverpref", "-prioritize_chacha"][..],
            chacha_first,
            "-tls1_3",
        ),
        (
            "prefer/13-chacha-second",
            &["-serverpref", "-prioritize_chacha"][..],
            aes_first,
            "-tls1_3",
        ),
        (
            "prefer/13-chacha-alone",
            &["-prioritize_chacha"][..],
            aes_first,
            "-tls1_3",
        ),
        ("prefer/12-client-order", &[][..], chacha_first12, "-tls1_2"),
        (
            "prefer/12-server-order",
            &["-serverpref"][..],
            chacha_first12,
            "-tls1_2",
        ),
        (
            "prefer/12-chacha-first",
            &["-serverpref", "-prioritize_chacha"][..],
            chacha_first12,
            "-tls1_2",
        ),
    ] {
        let list = if version == "-tls1_3" {
            "-ciphersuites"
        } else {
            "-cipher"
        };
        let ours = if version == "-tls1_3" {
            suites13
        } else {
            suites12
        };
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", list, ours]));
        server.extend(strings(flags));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", version, list, offered]));
        cases.push(Case::new(name, server, client, PING));
    }
    for (name, flags, version, groups) in [
        (
            "prefer/13-groups-client-order",
            &[][..],
            "-tls1_3",
            "*X25519:*P-256",
        ),
        (
            "prefer/13-groups-server-order",
            &["-serverpref"][..],
            "-tls1_3",
            "*X25519:*P-256",
        ),
        (
            "prefer/13-groups-one-share",
            &["-serverpref"][..],
            "-tls1_3",
            "X25519:P-256",
        ),
        (
            "prefer/12-curves-client-order",
            &[][..],
            "-tls1_2",
            "X25519:P-256",
        ),
        (
            "prefer/12-curves-server-order",
            &["-serverpref"][..],
            "-tls1_2",
            "X25519:P-256",
        ),
    ] {
        // The suite is pinned: with -serverpref the server's own list picks
        // it, and the library's puts ChaCha20-Poly1305 first.
        let pin = if version == "-tls1_3" {
            ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]
        } else {
            ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]
        };
        let mut server = identity("ed25519");
        server.extend(strings(&["-brief", "-groups", "P-256:X25519"]));
        server.extend(strings(&pin));
        server.extend(strings(flags));
        let mut client = trusting("ed25519");
        client.extend(strings(&["-brief", version, "-groups", groups]));
        client.extend(strings(&pin));
        cases.push(Case::new(name, server, client, PING));
    }
    // The server's first group, and its first scheme, are ones the client
    // does not offer: its order passes over them. In TLS 1.3 the client's
    // one share is for neither of the server's groups, so a
    // HelloRetryRequest asks for P-256.
    for (version, pin) in [
        ("-tls1_3", ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
        ("-tls1_2", ["-cipher", "ECDHE-RSA-AES256-GCM-SHA384"]),
    ] {
        let mut server = identity("rsa_pss_rsae");
        server.extend(strings(&[
            "-brief",
            "-serverpref",
            "-groups",
            "P-384:P-256",
        ]));
        server.extend(strings(&[
            "-sigalgs",
            "rsa_pss_rsae_sha512:rsa_pss_rsae_sha256",
        ]));
        server.extend(strings(&pin));
        let mut client = trusting("rsa_pss_rsae");
        client.extend(strings(&["-brief", version, "-groups", "X25519:P-256"]));
        client.extend(strings(&["-sigalgs", "rsa_pss_rsae_sha256"]));
        client.extend(strings(&pin));
        cases.push(Case::new(
            &format!("prefer/server-order-unoffered{version}"),
            server,
            client,
            PING,
        ));
    }
    for version in ["-tls1_3", "-tls1_2"] {
        for (order, flags) in [("client", &[][..]), ("server", &["-serverpref"][..])] {
            let mut server = identity("rsa_pss_rsae");
            server.extend(strings(&[
                "-brief",
                "-sigalgs",
                "rsa_pss_rsae_sha512:rsa_pss_rsae_sha256",
            ]));
            server.extend(strings(flags));
            let pin = if version == "-tls1_3" {
                ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]
            } else {
                ["-cipher", "ECDHE-RSA-AES256-GCM-SHA384"]
            };
            server.extend(strings(&pin));
            let mut client = trusting("rsa_pss_rsae");
            client.extend(strings(&["-brief", version]));
            client.extend(strings(&pin));
            client.extend(strings(&[
                "-sigalgs",
                "rsa_pss_rsae_sha256:rsa_pss_rsae_sha512",
            ]));
            cases.push(Case::new(
                &format!("prefer/sigalgs-{order}{version}"),
                server,
                client,
                PING,
            ));
        }
        // The CertificateRequest's schemes, and its certificate types in
        // TLS 1.2, by -client_sigalgs.
        let mut server = identity("ed25519");
        server.extend(strings(&[
            "-brief",
            "-verify",
            "1",
            "-client_sigalgs",
            "ed25519:ecdsa_secp256r1_sha256",
        ]));
        let mut client = trusting("ed25519");
        client.extend(strings(&["-brief", version]));
        client.extend(identity("ed25519"));
        cases.push(Case::new(
            &format!("client-sigalgs/server{version}"),
            server,
            client,
            PING,
        ));
        // A client held to schemes its key cannot sign with sends none.
        let mut server = identity("ed25519");
        server.extend(strings(&["-brief", "-verify", "1"]));
        let mut client = trusting("ed25519");
        client.extend(strings(&[
            "-brief",
            version,
            "-client_sigalgs",
            "ecdsa_secp256r1_sha256",
        ]));
        client.extend(identity("ed25519"));
        cases.push(Case::new(
            &format!("client-sigalgs/client{version}"),
            server,
            client,
            PING,
        ));
        // The CA names of -CAfile, and none under -no_ca_names, in the
        // client's full output.
        let pin = if version == "-tls1_3" {
            ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]
        } else {
            ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]
        };
        for (tag, flags) in [("", &[][..]), ("-no-ca-names", &["-no_ca_names"][..])] {
            let mut server = identity("ecdsa_secp256r1_sha256");
            server.extend(strings(&pin));
            server.extend(strings(&["-www", version, "-Verify", "1", "-CAfile"]));
            server.push(fixture("chain/root.pem"));
            server.extend(strings(flags));
            if version == "-tls1_3" {
                server.extend(strings(&["-num_tickets", "0"]));
            }
            let mut client = trusting("ecdsa_secp256r1_sha256");
            client.extend(strings(&pin));
            client.extend(strings(&["-ign_eof", version]));
            client.extend(identity("ed25519"));
            cases.push(Case::new(
                &format!("full-client-auth-ca{tag}{version}"),
                server,
                client,
                b"GET / HTTP/1.0\r\n\r\n",
            ));
        }
        // -no_dhe drops a line of the server's full output.
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&[version, "-no_dhe"]));
        let mut client = trusting("ecdsa_secp256r1_sha256");
        client.extend(strings(&["-brief", version]));
        cases.push(Case::new(
            &format!("server-output-no-dhe{version}"),
            server,
            client,
            PING,
        ));
        // Both sides without blocking, and `-rev`'s full output, which is
        // the oracle's `-brief` lines.
        let mut server = identity("ed25519");
        server.extend(strings(&["-nbio", "-rev"]));
        let mut client = trusting("ed25519");
        client.extend(strings(&["-brief", "-ign_eof", "-nbio", version]));
        cases.push(Case::new(
            &format!("nbio{version}"),
            server,
            client,
            &record_lines(),
        ));
    }
    // TLS 1.2 sessions of an ephemeral key exchange are not resumed under
    // -no_resume_ephemeral; RSA's are.
    for (name, cipher) in [
        ("no-resume-ephemeral/ecdhe", "ECDHE-RSA-AES128-GCM-SHA256"),
        ("no-resume-ephemeral/rsa", "AES128-GCM-SHA256"),
    ] {
        let mut server = identity("rsa_pss_rsae");
        server.extend(strings(&[
            "-brief",
            "-no_resume_ephemeral",
            "-cipher",
            cipher,
        ]));
        let mut client = trusting("rsa_pss_rsae");
        client.extend(strings(&[
            "-brief",
            "-tls1_2",
            "-reconnect",
            "-cipher",
            cipher,
        ]));
        let mut case = Case::new(name, server, client, PING);
        case.clients.truncate(1);
        cases.push(case.with_connections(6));
    }
    // The console options.
    let mut client = trusting("ed25519");
    client.extend(strings(&["-brief", "-no-interactive"]));
    let mut server = identity("ed25519");
    server.push("-brief".into());
    cases.push(Case::new(
        "console/no-interactive",
        server.clone(),
        client,
        PING,
    ));
    let mut client = trusting("ed25519");
    client.extend(strings(&["-brief", "-adv"]));
    cases.push(Case::new(
        "console/adv",
        server,
        client,
        b"abc{help}def\nx{{y}\n{bogus}\n{keyup:x}\n{quit}\n",
    ));
    let mut server = identity("ed25519");
    server.extend(strings(&[
        "-www",
        "-num_tickets",
        "0",
        "-ciphersuites",
        "TLS_AES_256_GCM_SHA384",
    ]));
    let mut client = trusting("ed25519");
    client.extend(strings(&[
        "-prexit",
        "-ign_eof",
        "-ciphersuites",
        "TLS_AES_256_GCM_SHA384",
    ]));
    cases.push(Case::new(
        "full-prexit",
        server,
        client,
        b"GET / HTTP/1.0\r\n\r\n",
    ));
    matrix("server_preference_and_the_settings_of_adr_0012", &cases);
}

/// `-strict` as a server against both oracles' TLS 1.2 clients: a P-256
/// leaf under a brainpoolP256r1, secp256k1 or P-384 authority, which no
/// server takes from a client of P-256 and X25519 alone (`no shared
/// cipher`) and every server takes from one that lists the authority's
/// curve too; 4.1.1's client cannot list secp256k1. The TLS library has
/// no arithmetic for the first two curves, so the first oracle makes the
/// chains, and oxi-ssl plays the server alone.
#[test]
fn strict_holds_each_authority_to_the_client_s_curves() {
    let Some(oracle) = oracles().into_iter().next() else {
        eprintln!(
            "SKIP strict_holds_each_authority_to_the_client_s_curves: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    };
    let dir = scratch("strict_chains", &oracle);
    let mut cases = Vec::new();
    for (curve, listed) in [
        ("brainpoolP256r1", Some("P-256:brainpoolP256r1")),
        ("secp256k1", None),
        ("P-384", Some("P-256:P-384")),
    ] {
        let file = |name: &str| {
            dir.join(format!("{curve}-{name}"))
                .to_str()
                .expect("utf-8 path")
                .to_string()
        };
        let make = |args: &[&str]| made_by(&oracle, args);
        let paramgen = format!("ec_paramgen_curve:{curve}");
        make(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            &paramgen,
            "-out",
            &file("ca.key"),
        ]);
        let subject = format!("/CN=CA {curve}");
        make(&[
            "req",
            "-x509",
            "-new",
            "-key",
            &file("ca.key"),
            "-subj",
            &subject,
            "-days",
            "3650",
            "-out",
            &file("ca.pem"),
        ]);
        make(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            &file("leaf.key"),
        ]);
        make(&[
            "req",
            "-new",
            "-key",
            &file("leaf.key"),
            "-subj",
            "/CN=localhost",
            "-out",
            &file("leaf.csr"),
        ]);
        make(&[
            "x509",
            "-req",
            "-in",
            &file("leaf.csr"),
            "-CA",
            &file("ca.pem"),
            "-CAkey",
            &file("ca.key"),
            "-set_serial",
            "2",
            "-days",
            "3650",
            "-sha256",
            "-out",
            &file("leaf.pem"),
        ]);
        let server = strings(&[
            "-brief",
            "-tls1_2",
            "-strict",
            "-cert",
            &file("leaf.pem"),
            "-key",
            &file("leaf.key"),
            "-cert_chain",
            &file("ca.pem"),
        ]);
        for (tag, groups) in [("unlisted", Some("P-256:X25519")), ("listed", listed)] {
            let Some(groups) = groups else {
                continue;
            };
            let client = strings(&[
                "-brief",
                "-tls1_2",
                "-groups",
                groups,
                "-cipher",
                "ECDHE-ECDSA-AES256-GCM-SHA384",
            ]);
            let mut case = Case::new(
                &format!("strict/{curve}-{tag}"),
                server.clone(),
                client,
                PING,
            );
            case.both = false;
            cases.push(case);
        }
    }
    matrix("strict_holds_each_authority_to_the_client_s_curves", &cases);
}

/// Runs `oracle` with `args`, which must succeed: the files a test makes.
fn made_by(oracle: &Oracle, args: &[&str]) {
    let made = command(&oracle.path)
        .args(args)
        .stdin(Stdio::null())
        .output_in_time()
        .unwrap_or_else(|err| panic!("{args:?}: {err}"));
    assert!(
        made.status.success(),
        "{args:?}: {}",
        readable(&made.stderr)
    );
}

/// The signatures of a chain `-strict` holds to a TLS 1.2 client's
/// schemes, as both oracles hold them: a PKCS #1 RSA signature is covered
/// by any RSA scheme of its digest the client offered, RSASSA-PSS and
/// EdDSA signatures never, and a self-issued certificate's own signature
/// is not checked. The same rule decides `-xcert`'s `EE signature` in TLS
/// 1.2 and, under `-strict`, its `CA signature` in either version. The
/// first oracle makes the RSA and Ed448 chains; the Ed25519 one is the
/// OCSP fixtures'.
#[test]
fn strict_holds_each_signature_to_the_client_s_schemes() {
    let Some(oracle) = oracles().into_iter().next() else {
        eprintln!(
            "SKIP strict_holds_each_signature_to_the_client_s_schemes: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    };
    let dir = scratch("strict_signatures", &oracle);
    let file = |name: &str| dir.join(name).to_str().expect("utf-8 path").to_string();
    let make = |args: &[&str]| made_by(&oracle, args);
    let key = |name: &str, algorithm: &[&str]| {
        let out = file(name);
        make(&[&["genpkey"][..], algorithm, &["-out", &out]].concat());
    };
    let root = |name: &str, subject: &str| {
        make(&[
            "req",
            "-x509",
            "-new",
            "-key",
            &file(&format!("{name}.key")),
            "-subj",
            subject,
            "-days",
            "3650",
            "-out",
            &file(&format!("{name}.pem")),
        ]);
    };
    let signed = |name: &str, subject: &str, issuer: &str, more: &[&str]| {
        let csr = file(&format!("{name}.csr"));
        make(&[
            "req",
            "-new",
            "-key",
            &file(&format!("{name}.key")),
            "-subj",
            subject,
            "-out",
            &csr,
        ]);
        let issuer_pem = file(&format!("{issuer}.pem"));
        let issuer_key = file(&format!("{issuer}.key"));
        let out = file(&format!("{name}.pem"));
        make(
            &[
                &[
                    "x509",
                    "-req",
                    "-in",
                    &csr,
                    "-CA",
                    &issuer_pem,
                    "-CAkey",
                    &issuer_key,
                ][..],
                &["-set_serial", "2", "-days", "3650", "-out", &out],
                more,
            ]
            .concat(),
        );
    };
    let rsa = ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"];
    let p256 = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"];
    key("rsa-root.key", &rsa);
    root("rsa-root", "/CN=RSA root");
    key("rsa-int.key", &rsa);
    signed("rsa-int", "/CN=RSA intermediate", "rsa-root", &["-sha256"]);
    key("ed448-root.key", &["-algorithm", "ED448"]);
    root("ed448-root", "/CN=Ed448 root");
    for name in ["leaf-pkcs1", "leaf-pss", "leaf-ed448"] {
        key(&format!("{name}.key"), &p256);
    }
    signed("leaf-pkcs1", "/CN=localhost", "rsa-int", &["-sha256"]);
    signed(
        "leaf-pss",
        "/CN=localhost",
        "rsa-root",
        &["-sha256", "-sigopt", "rsa_padding_mode:pss"],
    );
    signed("leaf-ed448", "/CN=localhost", "ed448-root", &[]);
    let pkcs1_chain = file("pkcs1-chain.pem");
    fs::write(
        &pkcs1_chain,
        [
            fs::read(file("rsa-int.pem")).expect("intermediate"),
            fs::read(file("rsa-root.pem")).expect("root"),
        ]
        .concat(),
    )
    .expect("chain");
    let plain = |leaf: &str, chain: &str| {
        vec![
            "-cert".to_string(),
            file(&format!("{leaf}.pem")),
            "-key".into(),
            file(&format!("{leaf}.key")),
            "-cert_chain".into(),
            chain.to_string(),
        ]
    };
    let ed25519_chain = vec![
        "-cert".to_string(),
        ocsp_path("certs/leaf-int.pem"),
        "-key".into(),
        ocsp_path("keys/leaf-int.pem"),
        "-cert_chain".into(),
        ocsp_path("certs/int.pem"),
    ];
    let extended = [
        identity("ed25519"),
        vec![
            "-xcert".to_string(),
            file("leaf-pkcs1.pem"),
            "-xkey".into(),
            file("leaf-pkcs1.key"),
            "-xchain".into(),
            pkcs1_chain.clone(),
        ],
    ]
    .concat();
    let rsa_schemes =
        "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pss_pss_sha256:rsa_pkcs1_sha256";
    let mut cases = Vec::new();
    for (name, server, strict, sigalgs) in [
        (
            "pkcs1-under-rsae-tls1_2",
            plain("leaf-pkcs1", &pkcs1_chain),
            true,
            Some("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256"),
        ),
        (
            "pkcs1-under-pss-tls1_2",
            plain("leaf-pkcs1", &pkcs1_chain),
            true,
            Some("ecdsa_secp256r1_sha256:rsa_pss_pss_sha256"),
        ),
        (
            "pkcs1-other-digest-tls1_2",
            plain("leaf-pkcs1", &pkcs1_chain),
            true,
            Some("ecdsa_secp256r1_sha256:rsa_pkcs1_sha384"),
        ),
        (
            "pss-signed-tls1_2",
            plain("leaf-pss", &file("rsa-root.pem")),
            true,
            Some(rsa_schemes),
        ),
        (
            "ed448-signed-tls1_2",
            plain("leaf-ed448", &file("ed448-root.pem")),
            true,
            Some("ecdsa_secp256r1_sha256:ed448"),
        ),
        ("ed25519-chain-tls1_2", ed25519_chain, true, None),
        (
            "xcert-pkcs1-under-rsae-tls1_2",
            extended.clone(),
            false,
            Some("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256"),
        ),
        (
            "xcert-pkcs1-under-rsae-strict-tls1_3",
            extended,
            true,
            Some("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256"),
        ),
    ] {
        let version = if name.ends_with("tls1_2") {
            "-tls1_2"
        } else {
            "-tls1_3"
        };
        let mut server_args = strings(&["-brief", version]);
        if strict {
            server_args.push("-strict".into());
        }
        server_args.extend(server);
        let mut client = strings(&["-brief", version]);
        if let Some(sigalgs) = sigalgs {
            client.extend(strings(&["-sigalgs", sigalgs]));
        }
        cases.push(Case::new(
            &format!("strict/{name}"),
            server_args,
            client,
            PING,
        ));
    }
    matrix(
        "strict_holds_each_signature_to_the_client_s_schemes",
        &cases,
    );
}

/// A server for the STARTTLS cases: what it sends, and what it reads, of
/// the dialogue.
#[derive(Clone, Copy, Debug)]
enum Step {
    Send(&'static [u8]),
    /// Reads up to a line's end.
    Line,
    /// Reads until these bytes have come.
    Until(&'static [u8]),
}

/// Runs `steps` against one client of a server on `listener`, then, with
/// `handshake`, a TLS 1.3 handshake of the TLS library's server and what
/// the client does after it; returns what the client sent before TLS and
/// how the connection ended.
fn starttls_server(
    listener: TcpListener,
    steps: Vec<Step>,
    handshake: bool,
) -> thread::JoinHandle<(Vec<u8>, String)> {
    thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let start = Instant::now();
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(_) if start.elapsed() < START => thread::sleep(Duration::from_millis(10)),
                Err(_) => return (Vec::new(), "no client came".to_string()),
            }
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut sent = Vec::new();
        let mut buf = [0u8; 1];
        for step in &steps {
            match *step {
                Step::Send(bytes) => {
                    if stream.write_all(bytes).is_err() {
                        return (sent, "the client went".to_string());
                    }
                }
                Step::Line | Step::Until(_) => {
                    let mark = sent.len();
                    loop {
                        let done = match *step {
                            Step::Until(needle) => {
                                sent[mark..].windows(needle.len()).any(|w| w == needle)
                            }
                            _ => sent[mark..].last() == Some(&b'\n'),
                        };
                        if done {
                            break;
                        }
                        match stream.read(&mut buf) {
                            Ok(1) => sent.push(buf[0]),
                            _ => return (sent, "the client went".to_string()),
                        }
                    }
                }
            }
        }
        if !handshake {
            return (sent, "closed after the dialogue".to_string());
        }
        let server = library_peer(Role::Client, oxi_ssl::tls::ProtocolVersion::Tls13);
        (sent, after_handshake(stream, server, b""))
    })
}

/// Lines of stderr, each without the error stack the oracle runs on past
/// a line it left open.
fn without_stacks(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| match line.find(":error:") {
            Some(at) if at >= 16 => line[..at - 16].to_string(),
            _ => line.to_string(),
        })
        .filter(|line| !line.is_empty() && !line.starts_with("write:errno="))
        .collect()
}

const R: Step = Step::Line;

/// One STARTTLS case: its name, the protocol, the client's further
/// options, the server's steps, and whether the handshake follows.
type Dialogue = (
    &'static str,
    &'static str,
    &'static [&'static str],
    Vec<Step>,
    bool,
);

/// Each `-starttls` protocol against servers written for it: the
/// dialogue that goes on to a TLS 1.3 handshake with the TLS library's
/// server, then ones that refuse or lack STARTTLS, or end. The oracle's
/// client and oxi-ssl's must send the same bytes before TLS, end the same
/// way, and print the same lines on stderr, the stack an oracle runs on
/// past an open line aside (docs/research/cli-s-client-server.md,
/// "STARTTLS").
#[test]
fn starttls_dialogues() {
    const FEATURES: &[u8] = b"<stream:stream id='1'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>";
    const MYSQL: &[u8] =
        b"\x1a\x00\x00\x00\x0a8.0\x00\x07\x00\x00\x0012345678\x00\xff\xff\x21\x02\x00\xff\xff\x15";
    let features = FEATURES;
    let mysql = MYSQL;
    let cases: Vec<Dialogue> = vec![
        (
            "smtp",
            "smtp",
            &[],
            vec![
                Step::Send(b"220 mx ESMTP\r\n"),
                R,
                Step::Send(b"250-mx\r\n250 STARTTLS\r\n"),
                R,
                Step::Send(b"220 go\r\n"),
            ],
            true,
        ),
        (
            "smtp-name",
            "smtp",
            &["-name", "mx.example"],
            vec![
                Step::Send(b"220-a\r\n220 b\r\n"),
                R,
                Step::Send(b"250 x\r\n"),
                R,
                Step::Send(b"220 go\r\n"),
            ],
            true,
        ),
        (
            "smtp-refused",
            "smtp",
            &[],
            vec![
                Step::Send(b"220 mx\r\n"),
                R,
                Step::Send(b"250 SIZE 10\r\n"),
                R,
                Step::Send(b"454 no\r\n"),
            ],
            false,
        ),
        (
            "lmtp",
            "lmtp",
            &[],
            vec![
                Step::Send(b"220 lm\r\n"),
                R,
                Step::Send(b"250-lm\r\n250 STARTTLS\r\n"),
                R,
                Step::Send(b"220 go\r\n"),
            ],
            true,
        ),
        (
            "pop3",
            "pop3",
            &[],
            vec![
                Step::Send(b"+OK a longer greeting\r\n"),
                R,
                Step::Send(b"+OK\r\n"),
            ],
            true,
        ),
        (
            "pop3-end",
            "pop3",
            &[],
            vec![Step::Send(b"+OK pop\r\n"), R],
            false,
        ),
        (
            "imap",
            "imap",
            &[],
            vec![
                Step::Send(b"* OK imap\r\n"),
                R,
                Step::Send(b"* CAPABILITY IMAP4rev1 STARTTLS\r\n. OK caps\r\n"),
                R,
                Step::Send(b". OK go\r\n"),
            ],
            true,
        ),
        (
            "imap-nocap",
            "imap",
            &[],
            vec![
                Step::Send(b"* OK imap\r\n"),
                R,
                Step::Send(b"* CAPABILITY IMAP4rev1\r\n.x OK\r\n"),
                R,
                Step::Send(b". NO\r\n"),
            ],
            false,
        ),
        (
            "ftp",
            "ftp",
            &[],
            vec![
                Step::Send(b"220-ftp\r\n220 ready\r\n"),
                R,
                Step::Send(b"234 go\r\n"),
            ],
            true,
        ),
        (
            "xmpp",
            "xmpp",
            &[],
            vec![
                Step::Until(b">"),
                Step::Send(features),
                Step::Until(b"/>"),
                Step::Send(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
            ],
            true,
        ),
        (
            "xmpp-server-name",
            "xmpp-server",
            &["-xmpphost", "jabber.example"],
            vec![
                Step::Until(b">"),
                Step::Send(features),
                Step::Until(b"/>"),
                Step::Send(b"<proceed/>"),
            ],
            true,
        ),
        (
            "xmpp-failure",
            "xmpp",
            &[],
            vec![
                Step::Until(b">"),
                Step::Send(features),
                Step::Until(b"/>"),
                Step::Send(b"<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
            ],
            false,
        ),
        (
            "telnet",
            "telnet",
            &[],
            vec![
                Step::Send(b"\xff\xfd."),
                Step::Until(b"\xff\xf0"),
                Step::Send(b"\xff\xfa.\x01\xff\xf0"),
            ],
            true,
        ),
        (
            "irc",
            "irc",
            &[],
            vec![R, Step::Send(b":srv 670 nick :STARTTLS successful\r\n")],
            true,
        ),
        (
            "irc-691",
            "irc",
            &[],
            vec![R, Step::Send(b":srv 691 nick :fail\r\n")],
            false,
        ),
        (
            "irc-421",
            "irc",
            &[],
            vec![
                R,
                Step::Send(b":srv 421 nick STARTTLS :Unknown command\r\n"),
            ],
            false,
        ),
        (
            "mysql",
            "mysql",
            &[],
            vec![Step::Send(mysql), Step::Until(&[0; 23])],
            true,
        ),
        (
            "mysql-short",
            "mysql",
            &[],
            vec![Step::Send(b"\x10\x00\x00\x00\x0aaaaaaaaaaaaaaa")],
            false,
        ),
        (
            "postgres",
            "postgres",
            &[],
            vec![Step::Until(b"\x16/"), Step::Send(b"S")],
            true,
        ),
        (
            "postgres-refused",
            "postgres",
            &[],
            vec![Step::Until(b"\x16/"), Step::Send(b"N")],
            false,
        ),
        (
            "nntp",
            "nntp",
            &[],
            vec![
                Step::Send(b"200 x\r\n"),
                R,
                Step::Send(b"101 c\r\nSTARTTLS\r\n.\r\n"),
                R,
                Step::Send(b"382 go\r\n"),
            ],
            true,
        ),
        (
            "nntp-refused",
            "nntp",
            &[],
            vec![
                Step::Send(b"200 x\r\n"),
                R,
                Step::Send(b"101 c\r\nSTARTTLS\r\n.\r\n"),
                R,
                Step::Send(b"580 no\r\n"),
            ],
            false,
        ),
        (
            "sieve",
            "sieve",
            &[],
            vec![
                Step::Send(b"\"STARTTLS\"\r\nOK \"ready\"\r\n"),
                R,
                Step::Send(b"OK \"go\"\r\n"),
            ],
            true,
        ),
        (
            "sieve-refused",
            "sieve",
            &[],
            vec![
                Step::Send(b"\"STARTTLS\"\r\nOK\r\n"),
                R,
                Step::Send(b"NO x\r\n"),
            ],
            false,
        ),
        (
            "ldap",
            "ldap",
            &[],
            vec![
                Step::Until(b"20037"),
                Step::Send(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"),
            ],
            true,
        ),
        (
            "ldap-refused",
            "ldap",
            &[],
            vec![
                Step::Until(b"20037"),
                Step::Send(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00"),
            ],
            false,
        ),
    ];
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP starttls_dialogues: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let ours = oxi_ssl();
    let mut failures = Vec::new();
    for oracle in &found {
        let dir = scratch("starttls_dialogues", oracle);
        for (name, protocol, extra, steps, handshake) in &cases {
            let mut runs = Vec::new();
            for binary in [oracle.path.as_path(), ours] {
                let listener = TcpListener::bind("127.0.0.1:0").expect("listens");
                let port = listener.local_addr().expect("address").port();
                let server = starttls_server(listener, steps.clone(), *handshake);
                let mut client = command(binary);
                client
                    .current_dir(&dir)
                    .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
                    .args(["-starttls", protocol, "-brief"])
                    .args(*extra);
                let (code, _, err) = Process::client(&mut client, Vec::new(), None).finish();
                let (sent, ended) = server.join().expect("the server ends");
                runs.push((sent, code, without_stacks(&readable(&err)), ended));
            }
            let (theirs, mine) = (&runs[0], &runs[1]);
            // The parity target is 4.1 (ADR 0005): another oracle must send
            // the same and end the same way, and its stderr is reported.
            if !oracle.at_least(4, 1) && theirs.2 != mine.2 {
                eprintln!("  other stderr {} {name}: {:?}", oracle.version, theirs.2);
            }
            let same = (&theirs.0, theirs.1, &theirs.3) == (&mine.0, mine.1, &mine.3)
                && (theirs.2 == mine.2 || !oracle.at_least(4, 1));
            if !same {
                failures.push(format!(
                    "{} {name}:\n  oracle {:?}\n  oxi-ssl {:?}",
                    oracle.version,
                    (
                        String::from_utf8_lossy(&theirs.0),
                        theirs.1,
                        &theirs.2,
                        &theirs.3
                    ),
                    (String::from_utf8_lossy(&mine.0), mine.1, &mine.2, &mine.3)
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `s_client -proxy` against a proxy written for it, which opens the
/// tunnel to the TLS library's server or refuses it: the oracle's client
/// and oxi-ssl's must send the same `CONNECT`, with and without
/// credentials, end the same way and say the same on stderr.
#[test]
fn proxy_tunnels() {
    let cases: Vec<(&str, &[&str], &'static [u8], bool)> = vec![
        (
            "open",
            &[],
            b"HTTP/1.0 200 Connection established\r\n\r\n",
            true,
        ),
        (
            "open-credentials",
            &["-proxy_user", "alice", "-proxy_pass", "pass:s3cret"],
            b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n",
            true,
        ),
        (
            "open-user",
            &["-proxy_user", "alice"],
            b"HTTP/1.0 201 Created\r\n\r\n",
            true,
        ),
        (
            "407",
            &[],
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            false,
        ),
        ("http2", &[], b"HTTP/2 200 OK\r\n\r\n", false),
        ("not-http", &[], b"http/1.0 200 OK\r\n\r\n", false),
    ];
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP proxy_tunnels: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let ours = oxi_ssl();
    let mut failures = Vec::new();
    for oracle in &found {
        let dir = scratch("proxy_tunnels", oracle);
        for (name, extra, answer, opens) in &cases {
            let steps = vec![Step::Until(b"\r\n\r\n"), Step::Send(answer)];
            let mut runs = Vec::new();
            for binary in [oracle.path.as_path(), ours] {
                let listener = TcpListener::bind("127.0.0.1:0").expect("listens");
                let port = listener.local_addr().expect("address").port();
                let proxy = starttls_server(listener, steps.clone(), *opens);
                let mut client = command(binary);
                client
                    .current_dir(&dir)
                    .args(["s_client", "-connect", "tls.example:443", "-brief"])
                    .args(["-proxy", &format!("127.0.0.1:{port}")])
                    .args(*extra);
                let (code, _, err) = Process::client(&mut client, Vec::new(), None).finish();
                let (sent, ended) = proxy.join().expect("the proxy ends");
                runs.push((sent, code, without_stacks(&readable(&err)), ended));
            }
            let (theirs, mine) = (&runs[0], &runs[1]);
            if !oracle.at_least(4, 1) && theirs.2 != mine.2 {
                eprintln!("  other stderr {} {name}: {:?}", oracle.version, theirs.2);
            }
            let same = (&theirs.0, theirs.1, &theirs.3) == (&mine.0, mine.1, &mine.3)
                && (theirs.2 == mine.2 || !oracle.at_least(4, 1));
            if !same {
                failures.push(format!(
                    "{} {name}:\n  oracle {:?}\n  oxi-ssl {:?}",
                    oracle.version,
                    (
                        String::from_utf8_lossy(&theirs.0),
                        theirs.1,
                        &theirs.2,
                        &theirs.3
                    ),
                    (String::from_utf8_lossy(&mine.0), mine.1, &mine.2, &mine.3)
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// One request to an `s_server` on `port` through the TLS library's
/// client: everything the server sends back until it closes.
fn fetch(port: u16, request: &[u8]) -> Vec<u8> {
    let start = Instant::now();
    let mut stream = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => break stream,
            Err(_) if start.elapsed() < START => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("connect: {err}"),
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut tls = library_peer(Role::Server, oxi_ssl::tls::ProtocolVersion::Tls13);
    let mut buf = vec![0u8; 1 << 16];
    let mut body = Vec::new();
    let mut asked = false;
    loop {
        let out = tls.take_output();
        if !out.is_empty() && stream.write_all(&out).is_err() {
            break;
        }
        if tls.is_connected() && !asked {
            tls.send(request).expect("sends");
            asked = true;
            continue;
        }
        loop {
            let read = tls.read(&mut buf);
            if read == 0 {
                break;
            }
            body.extend_from_slice(&buf[..read]);
        }
        if tls.peer_closed() {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tls.receive(&buf[..n], unix_now()).is_err() {
                    break;
                }
            }
        }
    }
    body
}

/// `s_server -WWW` and `-HTTP` against the oracle's, in a folder of their
/// own: each request's answer must be the oracle's, the error stack the
/// oracle sends after `Error opening` aside, but for a symbolic link out
/// of the folder, which the oracle serves and oxi-ssl answers as a file
/// that does not open.
#[test]
fn www_and_http_serve_their_folder_alone() {
    let requests: &[&[u8]] = &[
        b"GET /a.txt HTTP/1.0\r\n\r\n",
        b"GET /b.html HTTP/1.0\r\n",
        b"\r\nGET /sub/c.php HTTP/1.0\r\n",
        b"GET /c.php\r\n",
        b"GET /../secret.txt HTTP/1.0\r\n",
        b"GET /x..y:z HTTP/1.0\r\n",
        b"GET /a:b HTTP/1.0\r\n",
        b"GET /./sub/c.php HTTP/1.0\r\n",
        b"GET //etc/hosts HTTP/1.0\r\n",
        b"GET /sub HTTP/1.0\r\n",
        b"GET /. HTTP/1.0\r\n",
        b"GET /none HTTP/1.0\r\n",
        b"GET / HTTP/1.0\r\n",
        b"GET /%2e%2e/secret.txt HTTP/1.0\r\n",
        b"GET /a\x00b HTTP/1.0\r\n",
        b"GET /link.txt HTTP/1.0\r\n",
        b"GET /up/secret.txt HTTP/1.0\r\n",
    ];
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP www_and_http_serve_their_folder_alone: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let ours = oxi_ssl();
    let mut failures = Vec::new();
    for oracle in &found {
        let base = scratch("www_and_http", oracle);
        let folder = base.join("root");
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(folder.join("sub")).expect("folders");
        for (name, text) in [
            ("a.txt", "hello\n"),
            ("b.html", "<b>x</b>\n"),
            ("sub/c.php", "php\n"),
        ] {
            fs::write(folder.join(name), text).expect("writes");
        }
        fs::write(base.join("secret.txt"), "secret\n").expect("writes");
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink("../secret.txt", folder.join("link.txt"));
            let _ = std::os::unix::fs::symlink("..", folder.join("up"));
        }
        for mode in ["-WWW", "-HTTP"] {
            let mut answers = Vec::new();
            for binary in [oracle.path.as_path(), ours] {
                let held = free_port();
                let port = held.number;
                let mut server = command(binary);
                server
                    .current_dir(&folder)
                    .args(["s_server", "-accept", &format!("127.0.0.1:{port}"), mode])
                    .args(["-naccept", &requests.len().to_string()])
                    .args(identity("ed25519"));
                let process = Process::server(server);
                let got: Vec<Vec<u8>> = requests
                    .iter()
                    .map(|request| fetch(port, request))
                    .collect();
                let (_, _, err) = process.finish();
                answers.push((got, readable(&err)));
            }
            for (at, request) in requests.iter().enumerate() {
                let cut = |body: &[u8]| -> Vec<u8> {
                    let text = String::from_utf8_lossy(body);
                    match text.find("mode='r'\r\n") {
                        Some(at) => text[..at + 10].as_bytes().to_vec(),
                        None => body.to_vec(),
                    }
                };
                let (theirs, mine) = (cut(&answers[0].0[at]), cut(&answers[1].0[at]));
                let escapes =
                    request.starts_with(b"GET /link.txt") || request.starts_with(b"GET /up/");
                if escapes && cfg!(unix) {
                    let refused = String::from_utf8_lossy(&mine).contains("Error opening");
                    if !refused || !String::from_utf8_lossy(&theirs).contains("secret") {
                        failures.push(format!(
                            "{} {mode} {:?}: the oracle sent {:?}, oxi-ssl {:?}",
                            oracle.version,
                            String::from_utf8_lossy(request),
                            String::from_utf8_lossy(&theirs),
                            String::from_utf8_lossy(&mine)
                        ));
                    }
                } else if theirs != mine {
                    failures.push(format!(
                        "{} {mode} {:?}: the oracle sent {:?}, oxi-ssl {:?}",
                        oracle.version,
                        String::from_utf8_lossy(request),
                        String::from_utf8_lossy(&theirs),
                        String::from_utf8_lossy(&mine)
                    ));
                }
            }
            // `FILE:NAME` for each file served, on stderr.
            let files = |err: &str| -> Vec<String> {
                err.lines()
                    .filter(|l| l.starts_with("FILE:"))
                    .map(str::to_string)
                    .collect()
            };
            let (theirs, mine) = (files(&answers[0].1), files(&answers[1].1));
            let expected: Vec<String> = theirs
                .iter()
                .filter(|l| !l.contains("link.txt") && !l.contains("up/"))
                .cloned()
                .collect();
            if mine != expected {
                failures.push(format!(
                    "{} {mode}: FILE lines {mine:?}, the oracle's {theirs:?}",
                    oracle.version
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A peer that ends the stream after the handshake with no
/// `close_notify`: both commands take it as a failure, `s_client` with
/// exit 1 and `s_server` with `ERROR`, and as a close under
/// `-ignore_unexpected_eof`, as the oracle does.
#[test]
fn an_end_without_close_notify() {
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP an_end_without_close_notify: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let ours = oxi_ssl();
    let mut failures = Vec::new();
    for oracle in &found {
        for ignore in [false, true] {
            let flag: &[&str] = if ignore {
                &["-ignore_unexpected_eof"]
            } else {
                &[]
            };
            // The client: a library server that drops the stream after the
            // handshake.
            let mut clients = Vec::new();
            for binary in [oracle.path.as_path(), ours] {
                let listener = TcpListener::bind("127.0.0.1:0").expect("listens");
                let port = listener.local_addr().expect("address").port();
                let server = thread::spawn(move || {
                    let Some(mut stream) = accept_in_time(&listener) else {
                        return;
                    };
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut tls = library_peer(Role::Client, oxi_ssl::tls::ProtocolVersion::Tls13);
                    let mut buf = vec![0u8; 1 << 16];
                    while tls.is_handshaking() {
                        let _ = stream.write_all(&tls.take_output());
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if tls.receive(&buf[..n], unix_now()).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    let _ = stream.write_all(&tls.take_output());
                    thread::sleep(Duration::from_millis(300));
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                });
                let mut client = command(binary);
                client
                    .args([
                        "s_client",
                        "-connect",
                        &format!("127.0.0.1:{port}"),
                        "-ign_eof",
                    ])
                    .args(flag);
                let (code, out, _) = Process::client(&mut client, Vec::new(), None).finish();
                let _ = server.join();
                clients.push((
                    code,
                    String::from_utf8_lossy(&out)
                        .lines()
                        .last()
                        .map(str::to_string),
                ));
            }
            if clients[0] != clients[1] {
                failures.push(format!(
                    "{} client {flag:?}: oracle {:?}, oxi-ssl {:?}",
                    oracle.version, clients[0], clients[1]
                ));
            }
            // The server: a library client that drops the stream after the
            // handshake.
            let mut servers = Vec::new();
            for binary in [oracle.path.as_path(), ours] {
                let held = free_port();
                let port = held.number;
                let mut server = command(binary);
                server
                    .args([
                        "s_server",
                        "-accept",
                        &format!("127.0.0.1:{port}"),
                        "-naccept",
                        "1",
                    ])
                    .args(identity("ed25519"))
                    .args(flag);
                let process = Process::server(server);
                let start = Instant::now();
                let mut stream = loop {
                    match TcpStream::connect(("127.0.0.1", port)) {
                        Ok(stream) => break stream,
                        Err(_) if start.elapsed() < START => {
                            thread::sleep(Duration::from_millis(50))
                        }
                        Err(err) => panic!("connect: {err}"),
                    }
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut tls = library_peer(Role::Server, oxi_ssl::tls::ProtocolVersion::Tls13);
                let mut buf = vec![0u8; 1 << 16];
                while tls.is_handshaking() {
                    let _ = stream.write_all(&tls.take_output());
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tls.receive(&buf[..n], unix_now()).is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.write_all(&tls.take_output());
                // The server's tickets are read first, so that the end is a
                // FIN and not the reset of a socket closed with bytes unread.
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
                drop(stream);
                let (code, out, _) = process.finish();
                let lines: Vec<String> = String::from_utf8_lossy(&out)
                    .lines()
                    .filter(|l| {
                        matches!(
                            *l,
                            "DONE" | "ERROR" | "shutting down SSL" | "CONNECTION CLOSED"
                        )
                    })
                    .map(str::to_string)
                    .collect();
                servers.push((code, lines));
            }
            if servers[0] != servers[1] {
                failures.push(format!(
                    "{} server {flag:?}: oracle {:?}, oxi-ssl {:?}",
                    oracle.version, servers[0], servers[1]
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Hosts and ports both oracles find malformed or ambiguous, refused as
/// the options are read with no lookup and no wait, in `s_client -connect`
/// and its target, `-proxy`, and `s_server -accept`; and `:`, which names
/// neither and is looked up for nothing (`connect:errno=0`). An IPv6
/// address without brackets is one of them: `::1:1` once made oxi-ssl's
/// client connect to that address and wait.
#[test]
fn malformed_addresses_are_refused_as_the_oracles_refuse() {
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP malformed_addresses_are_refused_as_the_oracles_refuse: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let forms = [
        "::1",
        "::1:1",
        "a:b:c",
        "h:1:2",
        "bob:pw@h:p",
        "http://h:1",
        "[::1",
        "[::1]x",
        "[::1]]:1",
        "[::1]:1:2",
    ];
    let mut command_lines: Vec<Vec<String>> = Vec::new();
    for form in forms {
        command_lines.push(strings(&["s_client", "-connect", form]));
        command_lines.push(strings(&["s_client", form]));
        command_lines.push(strings(&["s_client", "-proxy", form, "-connect", "h:1"]));
        // The server's address comes first.
        command_lines.push(strings(&["s_client", "-proxy", form, "-connect", form]));
        let mut server = strings(&["s_server", "-accept", form]);
        server.extend(identity("ed25519"));
        command_lines.push(server);
    }
    for form in [":", "[]:"] {
        command_lines.push(strings(&["s_client", "-connect", form]));
        command_lines.push(strings(&["s_client", "-proxy", form, "-connect", "h:1"]));
    }
    let run = |binary: &Path, args: &[String]| {
        let output = command(binary)
            .args(args)
            .stdin(Stdio::null())
            .output_within(Duration::from_secs(20))
            .unwrap_or_else(|err| panic!("{args:?}: {err}"));
        // 3.5.10's client names the host it connects to first.
        let err: String = readable(&output.stderr)
            .lines()
            .filter(|line| !line.starts_with("Connecting to "))
            .map(|line| format!("{line}\n"))
            .collect();
        (output.status.code(), err)
    };
    let mut failures = Vec::new();
    for oracle in &found {
        for args in &command_lines {
            let (theirs, ours) = (run(&oracle.path, args), run(oxi_ssl(), args));
            if theirs != ours {
                failures.push(format!(
                    "{} {args:?}: oracle {theirs:?}, oxi-ssl {ours:?}",
                    oracle.version
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `s_server -unix`, which both oracles' servers cannot accept on (they
/// print `ACCEPTunknown:error` and end), serving each oracle's `s_client
/// -unix` and oxi-ssl's, and `-unlink`, which takes the place of what is
/// at the path first.
#[cfg(unix)]
#[test]
fn unix_domain_sockets() {
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP unix_domain_sockets: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let ours = oxi_ssl();
    for oracle in &found {
        // A socket's path must be short; the target folder's is long.
        let path = std::env::temp_dir().join(format!(
            "oxi-ssl-{}-{}.sock",
            std::process::id(),
            oracle.release.0
        ));
        fs::write(&path, b"in the way").expect("writes");
        let mut server = command(ours);
        server
            .arg("s_server")
            .arg("-unix")
            .arg(&path)
            // The readiness probe below is the first connection.
            .args(["-unlink", "-naccept", "3", "-rev"])
            .args(identity("ed25519"));
        let process = Process::server(server);
        let start = Instant::now();
        while std::os::unix::net::UnixStream::connect(&path).is_err() && start.elapsed() < START {
            thread::sleep(Duration::from_millis(50));
        }
        for client in [oracle.path.as_path(), ours] {
            let mut command = command(client);
            command
                .arg("s_client")
                .arg("-unix")
                .arg(&path)
                .args(["-brief", "-ign_eof"]);
            let (code, out, err) =
                Process::client(&mut command, b"ping\nCLOSE\n".to_vec(), None).finish();
            assert_eq!(
                code,
                0,
                "{} {}: {}",
                oracle.version,
                client.display(),
                String::from_utf8_lossy(&err)
            );
            assert_eq!(
                String::from_utf8_lossy(&out),
                "gnip\n",
                "{}",
                client.display()
            );
        }
        let (code, _, err) = process.finish();
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
        let _ = fs::remove_file(&path);
    }
}

/// `cases` run as the full-output cases run: the suite pinned on both
/// sides and, in TLS 1.3, no tickets, which the oracle's client may or may
/// not stay to read; a case whose name ends in `tls1_2` runs TLS 1.2, the
/// rest TLS 1.3.
fn pinned(mut cases: Vec<Case>) -> Vec<Case> {
    for case in &mut cases {
        let version = if case.name.ends_with("tls1_2") {
            "-tls1_2"
        } else {
            "-tls1_3"
        };
        case.server.extend(staple_version(version));
        for client in &mut case.clients {
            client.args.extend(strings(&staple_pin(version)));
        }
    }
    cases
}

/// An OCSP fixture's path, as a command-line argument.
fn ocsp_path(relative: &str) -> String {
    ocsp_fixture(relative)
        .to_str()
        .expect("utf-8 path")
        .to_string()
}

/// A folder of test-time files for `test`, made afresh for each run of the
/// test binary.
fn made_dir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cli_s_client_server/{test}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// `-verifyCA*` and `-chainCA*`, `-build_chain`, and the chain each side
/// sends: a certificate without one goes with the path its store finds
/// above it, the anchor included, from `-chainCAfile` when given and the
/// trust store otherwise; `-build_chain` builds a path that verifies, from
/// the given chain alone when there is one; the peer is checked against
/// `-verifyCA*` in place of the trust store, and never against the chain
/// store, which holds the peer's root in the `chaincafile-decides-nothing`
/// cases; and a failure deeper in the chain than `-verify`'s depth ends
/// the handshake, as `-verify_return_error` would. TLS 1.3 runs the ML-DSA
/// chain, TLS 1.2 the OCSP fixtures' Ed25519 one.
#[test]
fn separate_stores_and_chains() {
    let dir = made_dir("stores");
    let path = |name: &str| dir.join(name).to_str().expect("utf-8 path").to_string();
    let read = |relative: &str| fs::read(fixture(relative)).expect("fixture");
    fs::write(
        path("bundle.pem"),
        [read("chain/intermediate.pem"), read("chain/root.pem")].concat(),
    )
    .expect("bundle");
    // A hashed folder holding the root, as `-verifyCApath` reads it.
    let root = certificate_at(&fixture("chain/root.pem"));
    let hashed = dir.join("hashed");
    fs::create_dir_all(&hashed).expect("folder");
    fs::write(
        hashed.join(format!(
            "{:08x}.0",
            oxi_ssl::x509::subject_hash(root.subject())
        )),
        read("chain/root.pem"),
    )
    .expect("hashed root");
    let ed_bundle = path("ed-bundle.pem");
    fs::write(
        &ed_bundle,
        [
            fs::read(ocsp_fixture("certs/int.pem")).expect("int"),
            fs::read(ocsp_fixture("certs/ca.pem")).expect("ca"),
        ]
        .concat(),
    )
    .expect("ed bundle");
    let leaf = || {
        vec![
            "-cert".to_string(),
            fixture("chain/leaf.pem"),
            "-key".into(),
            fixture("chain/leaf.key"),
        ]
    };
    let mut cases = Vec::new();
    // What the server sends, and how the client's stores check it.
    for (name, server, client) in [
        (
            "auto-cafile",
            vec!["-CAfile", "@bundle.pem"],
            vec!["-CAfile", "%chain/root.pem"],
        ),
        (
            "auto-partial",
            vec!["-CAfile", "%chain/intermediate.pem"],
            vec!["-CAfile", "%chain/root.pem"],
        ),
        (
            "auto-chaincafile",
            vec!["-chainCAfile", "@bundle.pem"],
            vec!["-CAfile", "%chain/root.pem"],
        ),
        (
            "chaincafile-over-cafile",
            vec!["-CAfile", "@bundle.pem", "-chainCAfile", "%chain/root.pem"],
            vec!["-CAfile", "%chain/root.pem"],
        ),
        (
            "verifycafile-builds-nothing",
            vec!["-verifyCAfile", "@bundle.pem"],
            vec!["-CAfile", "%chain/root.pem"],
        ),
        (
            "build-chain",
            vec!["-build_chain", "-CAfile", "@bundle.pem"],
            vec!["-CAfile", "%chain/root.pem"],
        ),
        (
            "build-chain-given",
            vec![
                "-build_chain",
                "-cert_chain",
                "@bundle.pem",
                "-CAfile",
                "%bad/stranger-root.pem",
            ],
            vec!["-CAfile", "%chain/root.pem"],
        ),
        (
            "given-chain-alone",
            vec![
                "-cert_chain",
                "%chain/intermediate.pem",
                "-CAfile",
                "@bundle.pem",
            ],
            vec!["-CAfile", "%chain/root.pem"],
        ),
        (
            "verifycafile",
            vec!["-cert_chain", "%chain/intermediate.pem"],
            vec!["-verifyCAfile", "%chain/root.pem"],
        ),
        (
            "verifycafile-over-cafile",
            vec!["-cert_chain", "%chain/intermediate.pem"],
            vec![
                "-CAfile",
                "%chain/root.pem",
                "-verifyCAfile",
                "%bad/stranger-root.pem",
            ],
        ),
        (
            "verifycafile-under-stranger",
            vec!["-cert_chain", "%chain/intermediate.pem"],
            vec![
                "-CAfile",
                "%bad/stranger-root.pem",
                "-verifyCAfile",
                "%chain/root.pem",
            ],
        ),
        (
            "chaincafile-decides-nothing",
            vec!["-cert_chain", "%chain/intermediate.pem"],
            vec![
                "-chainCAfile",
                "%chain/root.pem",
                "-CAfile",
                "%bad/stranger-root.pem",
            ],
        ),
        (
            "chaincafile-decides-nothing-refused",
            vec!["-cert_chain", "%chain/intermediate.pem"],
            vec![
                "-verify_return_error",
                "-chainCAfile",
                "%chain/root.pem",
                "-CAfile",
                "%bad/stranger-root.pem",
            ],
        ),
        (
            "chaincafile-beside-stranger-verifycafile",
            vec!["-cert_chain", "%chain/intermediate.pem"],
            vec![
                "-chainCAfile",
                "%chain/root.pem",
                "-verifyCAfile",
                "%bad/stranger-root.pem",
            ],
        ),
        (
            "verifycapath",
            vec!["-cert_chain", "%chain/intermediate.pem"],
            vec!["-verifyCApath", "@hashed"],
        ),
        (
            "verify-depth-1",
            vec!["-cert_chain", "@bundle.pem"],
            vec!["-verify", "1", "-CAfile", "%bad/stranger-root.pem"],
        ),
        (
            "verify-depth-2",
            vec!["-cert_chain", "@bundle.pem"],
            vec!["-verify", "2", "-CAfile", "%bad/stranger-root.pem"],
        ),
        // `-verify_depth N` alone: a path past N + 1 certificates fails
        // with error 22 at its top, and then with the error the top has,
        // 20 for the intermediate under 0 and 19 for the root under 1.
        (
            "verify-depth-option-0",
            vec!["-cert_chain", "@bundle.pem"],
            vec!["-verify_depth", "0", "-CAfile", "%bad/stranger-root.pem"],
        ),
        (
            "verify-depth-option-1",
            vec!["-cert_chain", "@bundle.pem"],
            vec!["-verify_depth", "1", "-CAfile", "%bad/stranger-root.pem"],
        ),
        (
            "verify-depth-option-1-return-error",
            vec!["-cert_chain", "@bundle.pem"],
            vec![
                "-verify_depth",
                "1",
                "-verify_return_error",
                "-CAfile",
                "%bad/stranger-root.pem",
            ],
        ),
        (
            "verifycastore",
            vec!["-cert_chain", "%chain/intermediate.pem"],
            vec!["-verifyCAstore", "@bundle.pem"],
        ),
    ] {
        let resolve = |args: &[&str]| -> Vec<String> {
            args.iter()
                .map(|arg| match (arg.strip_prefix('@'), arg.strip_prefix('%')) {
                    (Some(made), _) => path(made),
                    (_, Some(fixed)) => fixture(fixed),
                    _ => (*arg).to_string(),
                })
                .collect()
        };
        let mut server_args = leaf();
        server_args.extend(resolve(&server));
        cases.push(Case::new(
            &format!("stores/server-sends-{name}"),
            server_args,
            resolve(&client),
            PING,
        ));
    }
    // What the client sends, and how the server's stores check it.
    for (name, client) in [
        ("auto", vec!["-CAfile", "@bundle.pem"]),
        (
            "chaincafile",
            vec![
                "-chainCAfile",
                "@bundle.pem",
                "-CAfile",
                "%bad/stranger-root.pem",
            ],
        ),
        (
            "build-chain",
            vec!["-build_chain", "-CAfile", "@bundle.pem"],
        ),
        (
            "build-chain-given",
            vec!["-build_chain", "-cert_chain", "@bundle.pem"],
        ),
    ] {
        let client_args: Vec<String> =
            leaf()
                .into_iter()
                .chain(client.iter().map(|arg| {
                    match (arg.strip_prefix('@'), arg.strip_prefix('%')) {
                        (Some(made), _) => path(made),
                        (_, Some(fixed)) => fixture(fixed),
                        _ => (*arg).to_string(),
                    }
                }))
                .collect();
        let mut server = identity("ed25519");
        server.extend(strings(&["-brief", "-verify", "5", "-verifyCAfile"]));
        server.push(fixture("chain/root.pem"));
        server.extend(["-CAfile".to_string(), fixture("bad/stranger-root.pem")]);
        cases.push(Case::new(
            &format!("stores/client-sends-{name}"),
            server,
            client_args,
            PING,
        ));
    }
    // A server that refuses an incomplete chain shows the client's: TLS 1.2,
    // whose refusal reaches the client during its handshake.
    cases.push(Case::new(
        "stores/client-sends-chaincafile-checked-tls1_2",
        strings(&[
            "-brief",
            "-Verify",
            "5",
            "-verify_return_error",
            "-verifyCAfile",
        ])
        .into_iter()
        .chain([ocsp_path("certs/ca.pem")])
        .chain(identity("ed25519"))
        .collect(),
        vec![
            "-cert".to_string(),
            ocsp_path("certs/leaf-int.pem"),
            "-key".into(),
            ocsp_path("keys/leaf-int.pem"),
            "-chainCAfile".into(),
            ed_bundle.clone(),
            "-CAfile".into(),
            fixture("bad/stranger-root.pem"),
        ],
        PING,
    ));
    // The chain store holds the client's root, and the server's trust
    // store a stranger, so the check fails unless the chain store decides
    // it; and beside a stranger `-verifyCAfile`. The refusal runs TLS 1.2,
    // whose alert reaches the client during its handshake.
    for (name, server) in [
        (
            "client-sends-chaincafile-decides-nothing",
            vec!["-CAfile".to_string(), fixture("bad/stranger-root.pem")],
        ),
        (
            "client-sends-chaincafile-beside-stranger-verifycafile",
            vec![
                "-verifyCAfile".to_string(),
                fixture("bad/stranger-root.pem"),
            ],
        ),
    ] {
        let mut server_args = identity("ed25519");
        server_args.extend(strings(&["-brief", "-verify", "5", "-chainCAfile"]));
        server_args.push(fixture("chain/root.pem"));
        server_args.extend(server);
        let mut client = leaf();
        client.extend(["-cert_chain".to_string(), fixture("chain/intermediate.pem")]);
        cases.push(Case::new(
            &format!("stores/{name}"),
            server_args,
            client,
            PING,
        ));
    }
    cases.push(Case::new(
        "stores/client-sends-chaincafile-decides-nothing-refused-tls1_2",
        strings(&[
            "-brief",
            "-Verify",
            "5",
            "-verify_return_error",
            "-chainCAfile",
        ])
        .into_iter()
        .chain([ocsp_path("certs/ca.pem")])
        .chain(["-CAfile".to_string(), fixture("bad/stranger-root.pem")])
        .chain(identity("ed25519"))
        .collect(),
        vec![
            "-cert".to_string(),
            ocsp_path("certs/leaf-int.pem"),
            "-key".into(),
            ocsp_path("keys/leaf-int.pem"),
            "-cert_chain".into(),
            ocsp_path("certs/int.pem"),
        ],
        PING,
    ));
    // A client chain of three under `-verify 1` and `-verify 2`, its root
    // a stranger: the self-signed root at depth 2 (error 19) ends the
    // handshake past the depth and is passed over within it.
    for depth in ["1", "2"] {
        cases.push(Case::new(
            &format!("stores/client-sends-verify-depth-{depth}-tls1_2"),
            strings(&["-brief", "-verify", depth, "-CAfile"])
                .into_iter()
                .chain([fixture("bad/stranger-root.pem")])
                .chain(identity("ed25519"))
                .collect(),
            vec![
                "-cert".to_string(),
                ocsp_path("certs/leaf-int.pem"),
                "-key".into(),
                ocsp_path("keys/leaf-int.pem"),
                "-cert_chain".into(),
                ed_bundle.clone(),
            ],
            PING,
        ));
    }
    // A valid chain of four under `-verify 1` and `-verify_depth 1`, in
    // either role: `-verify N` holds failures to N and leaves the chain's
    // length alone, where `-verify_depth 1` fails it with 22, then 20.
    let four = four_certificates(&dir);
    for (name, check) in [
        ("verify-1-four", ["-verify", "1"]),
        ("verify-depth-option-1-four", ["-verify_depth", "1"]),
    ] {
        let mut client = vec!["-CAfile".to_string(), four.root.clone()];
        client.extend(strings(&check));
        cases.push(Case::new(
            &format!("stores/server-sends-{name}"),
            four.identity(),
            client,
            PING,
        ));
    }
    let mut server = vec!["-Verify".to_string(), "1".into(), "-CAfile".into()];
    server.push(four.root.clone());
    server.extend(identity("ed25519"));
    cases.push(Case::new(
        "stores/client-sends-verify-1-four",
        server,
        four.identity(),
        PING,
    ));
    // TLS 1.2, with the Ed25519 chain.
    let ed_leaf = vec![
        "-cert".to_string(),
        ocsp_path("certs/leaf-int.pem"),
        "-key".into(),
        ocsp_path("keys/leaf-int.pem"),
    ];
    for (name, server) in [
        ("auto", vec!["-CAfile".to_string(), ed_bundle.clone()]),
        (
            "build-chain",
            vec![
                "-build_chain".to_string(),
                "-chainCAfile".into(),
                ed_bundle.clone(),
            ],
        ),
    ] {
        let mut server_args = ed_leaf.clone();
        server_args.extend(server);
        cases.push(Case::new(
            &format!("stores/{name}-tls1_2"),
            server_args,
            vec!["-CAfile".to_string(), ocsp_path("certs/ca.pem")],
            PING,
        ));
    }
    matrix("separate_stores_and_chains", &pinned(cases));
}

/// A valid Ed25519 chain of four, made with the library: a root, two
/// intermediates and a leaf for `localhost`.
struct FourCertificates {
    root: String,
    chain: String,
    leaf: String,
    key: String,
}

impl FourCertificates {
    /// `-cert`, `-key` and `-cert_chain` of the leaf and its intermediates.
    fn identity(&self) -> Vec<String> {
        vec![
            "-cert".to_string(),
            self.leaf.clone(),
            "-key".into(),
            self.key.clone(),
            "-cert_chain".into(),
            self.chain.clone(),
        ]
    }
}

fn four_certificates(dir: &Path) -> FourCertificates {
    use oxi_ssl::asn1::DateTime;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::ed25519::SigningKey;
    use oxi_ssl::x509::name::attribute;
    use oxi_ssl::x509::{
        Algorithm, AttributeValue, BasicConstraints, CertificateBuilder, Extension, KeyUsage, Name,
        Validity,
    };
    let name = |text: &str| {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    };
    let date = |year: u16| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
    let validity = Validity::new(date(2026), date(2036));
    let keys: Vec<PrivateKey> = (61..65)
        .map(|seed| PrivateKey::from(SigningKey::from_seed(&[seed; 32])))
        .collect();
    let names = ["four-root", "four-int1", "four-int2", "localhost"];
    let mut pems = Vec::new();
    for (index, subject) in names.iter().enumerate() {
        let signer = &keys[index.saturating_sub(1)];
        let mut builder = CertificateBuilder::new(
            u64::try_from(index + 1).expect("serial").into(),
            name(names[index.saturating_sub(1)]),
            validity,
            name(subject),
            &keys[index].public_key(),
        );
        if index < 3 {
            builder = builder
                .extension(Extension::from_value(
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: None,
                    },
                ))
                .extension(Extension::from_value(
                    true,
                    &KeyUsage::new(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN).expect("usage"),
                ));
        }
        let algorithm = Algorithm::for_key(signer.algorithm(), None).expect("Ed25519");
        pems.push(
            builder
                .sign_deterministic(signer, algorithm)
                .expect("certificate")
                .to_pem(),
        );
    }
    let file = |name: &str, text: &str| {
        let path = dir.join(name);
        fs::write(&path, text).unwrap_or_else(|err| panic!("{name}: {err}"));
        path.to_str().expect("utf-8 path").to_string()
    };
    FourCertificates {
        root: file("four-root.pem", &pems[0]),
        chain: file("four-chain.pem", &[pems[2].as_str(), &pems[1]].concat()),
        leaf: file("four-leaf.pem", &pems[3]),
        key: file("four-leaf.key", &keys[3].to_pem()),
    }
}

/// A certificate read from `path`.
fn certificate_at(path: &str) -> oxi_ssl::x509::Certificate {
    oxi_ssl::x509::Certificate::from_pem(&fs::read(path).expect("certificate")).expect("PEM")
}

/// The files a [`CrlResponder`] serves, by name.
type Served = std::sync::Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Serves CRLs over HTTP on a loopback port until dropped: `GET /NAME`
/// answers 200 with the file of that name, anything else 404.
struct CrlResponder {
    port: u16,
    files: Served,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl CrlResponder {
    fn start() -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("an address").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let files: Served = std::sync::Arc::default();
        let served = files.clone();
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                    head.push(byte[0]);
                }
                let target = String::from_utf8_lossy(&head)
                    .split(' ')
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let found = served
                    .lock()
                    .expect("files")
                    .iter()
                    .find(|(name, _)| target == format!("/{name}"))
                    .map(|(_, body)| body.clone());
                let answer = match found {
                    Some(body) => [
                        format!(
                            "HTTP/1.0 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        )
                        .into_bytes(),
                        body,
                    ]
                    .concat(),
                    None => b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
                };
                let _ = stream.write_all(&answer);
            }
        });
        Self {
            port,
            files,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for CrlResponder {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A CA and leaves whose CRL distribution points name a responder's port,
/// made for each run of the test: `good` (a clean CRL), `revoked` (a CRL
/// that revokes it), `missing` (a 404); `int` and `under-int` a chain
/// below the CA whose two CRLs are missing.
struct CrlFiles {
    dir: PathBuf,
    files: Vec<(String, Vec<u8>)>,
}

impl CrlFiles {
    fn make(dir: &Path, port: u16) -> Self {
        use oxi_ssl::asn1::DateTime;
        use oxi_ssl::pkcs::PrivateKey;
        use oxi_ssl::pkey::ed25519::SigningKey;
        use oxi_ssl::x509::name::attribute;
        use oxi_ssl::x509::{
            Algorithm, AttributeValue, BasicConstraints, CertificateBuilder, CrlBuilder,
            CrlDistributionPoints, DistributionPoint, DistributionPointName, Extension,
            GeneralName, KeyUsage, Name, RevokedCertificate, Validity,
        };
        fs::create_dir_all(dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        let name = |text: &str| {
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
        };
        let date = |year: u16| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
        let key = |seed: u8| PrivateKey::from(SigningKey::from_seed(&[seed; 32]));
        let algorithm =
            |key: &PrivateKey| Algorithm::for_key(key.algorithm(), None).expect("Ed25519");
        let validity = Validity::new(date(2026), date(2036));
        let (ca_key, int_key, leaf_key) = (key(41), key(42), key(43));
        let ca_extensions = || {
            [
                Extension::from_value(
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: None,
                    },
                ),
                Extension::from_value(
                    true,
                    &KeyUsage::new(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN).expect("usage"),
                ),
            ]
        };
        let point = |path: &str| {
            Extension::from_value(
                false,
                &CrlDistributionPoints(vec![DistributionPoint {
                    distribution_point: Some(DistributionPointName::FullName(vec![
                        GeneralName::Uri(format!("http://127.0.0.1:{port}/{path}")),
                    ])),
                    reasons: None,
                    crl_issuer: None,
                }]),
            )
        };
        let issue = |serial: u64,
                     (issuer, subject): (&str, &str),
                     public: &PrivateKey,
                     signer: &PrivateKey,
                     ca: bool,
                     crl: Option<&str>| {
            let mut builder = CertificateBuilder::new(
                serial.into(),
                name(issuer),
                validity,
                name(subject),
                &public.public_key(),
            );
            if ca {
                for extension in ca_extensions() {
                    builder = builder.extension(extension);
                }
            }
            if let Some(path) = crl {
                builder = builder.extension(point(path));
            }
            builder
                .sign_deterministic(signer, algorithm(signer))
                .expect("certificate")
        };
        let crl = |revoked: Option<u64>| {
            let mut builder = CrlBuilder::new(name("crl-ca"), date(2026)).next_update(date(2036));
            if let Some(serial) = revoked {
                builder = builder.revoke(RevokedCertificate::new(serial.into(), date(2026)));
            }
            builder
                .sign_deterministic(&ca_key, algorithm(&ca_key))
                .expect("crl")
                .into_der()
        };
        let write = |file: &str, text: &str| {
            fs::write(dir.join(file), text).unwrap_or_else(|err| panic!("{file}: {err}"));
        };
        write(
            "ca.pem",
            &issue(1, ("crl-ca", "crl-ca"), &ca_key, &ca_key, true, None).to_pem(),
        );
        write(
            "int.pem",
            &issue(
                2,
                ("crl-ca", "crl-int"),
                &int_key,
                &ca_key,
                true,
                Some("missing-int.crl"),
            )
            .to_pem(),
        );
        for (serial, leaf, path) in [
            (3, "good", "ca.crl"),
            (4, "revoked", "rev.crl"),
            (5, "missing", "missing.crl"),
        ] {
            write(
                &format!("{leaf}.pem"),
                &issue(
                    serial,
                    ("crl-ca", "localhost"),
                    &leaf_key,
                    &ca_key,
                    false,
                    Some(path),
                )
                .to_pem(),
            );
        }
        write(
            "under-int.pem",
            &issue(
                6,
                ("crl-int", "localhost"),
                &leaf_key,
                &int_key,
                false,
                Some("missing-leaf.crl"),
            )
            .to_pem(),
        );
        write("leaf.key", &leaf_key.to_pem());
        let clean = crl(None);
        let pem = oxi_ssl::x509::CertificateRevocationList::from_der(&clean)
            .expect("crl")
            .to_pem();
        write("clean.crl.pem", &pem);
        Self {
            dir: dir.to_path_buf(),
            files: vec![("ca.crl".into(), clean), ("rev.crl".into(), crl(Some(4)))],
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir
            .join(name)
            .to_str()
            .expect("utf-8 path")
            .to_string()
    }
}

/// `-crl_download` in both commands: the client fetches the CRLs a check
/// needs from the certificates' distribution points, `-CRL`'s passed over,
/// and names each that gives none just before the failure it causes; the
/// server does so only for a check against a `-verifyCA*` store, as 4.1.1
/// does.
#[test]
fn crl_download_in_both_roles() {
    // The responder listens before the leaves name its port.
    let responder = CrlResponder::start();
    let files = CrlFiles::make(&made_dir("crl-download"), responder.port);
    responder
        .files
        .lock()
        .expect("files")
        .extend(files.files.iter().cloned());
    let mut cases = Vec::new();
    let served = |leaf: &str, more: &[String]| {
        let mut args = vec![
            "-cert".to_string(),
            files.path(&format!("{leaf}.pem")),
            "-key".into(),
            files.path("leaf.key"),
        ];
        args.extend(more.iter().cloned());
        args
    };
    for version in ["", "-tls1_2"] {
        for leaf in ["good", "revoked", "missing"] {
            for (name, client) in [
                ("download", &["-crl_check", "-crl_download"][..]),
                ("download-brief", &["-crl_check", "-crl_download", "-brief"]),
                (
                    "download-return-error",
                    &["-crl_check", "-crl_download", "-verify_return_error"],
                ),
                ("no-check", &["-crl_download"]),
            ] {
                let mut client_args = vec!["-CAfile".to_string(), files.path("ca.pem")];
                client_args.extend(strings(client));
                cases.push(Case::new(
                    &format!("crl/client-{leaf}-{name}{version}"),
                    served(leaf, &[]),
                    client_args,
                    PING,
                ));
            }
        }
    }
    // -CRL's CRL neither stops the download nor counts.
    cases.push(Case::new(
        "crl/client-crl-file-passed-over",
        served("missing", &[]),
        vec![
            "-CAfile".to_string(),
            files.path("ca.pem"),
            "-CRL".into(),
            files.path("clean.crl.pem"),
            "-crl_check".into(),
            "-crl_download".into(),
        ],
        PING,
    ));
    // Two failed downloads, each before its certificate's failure.
    cases.push(Case::new(
        "crl/client-chain",
        served(
            "under-int",
            &["-cert_chain".to_string(), files.path("int.pem")],
        ),
        strings(&["-crl_check_all", "-crl_download", "-CAfile"])
            .into_iter()
            .chain([files.path("ca.pem")])
            .collect(),
        PING,
    ));
    // The server downloads for a check against -verifyCAfile alone.
    for store in ["-CAfile", "-verifyCAfile"] {
        for leaf in ["good", "revoked", "missing"] {
            let mut server = identity("ed25519");
            server.extend(strings(&["-brief", "-verify", "5", store]));
            server.push(files.path("ca.pem"));
            server.extend(strings(&["-crl_check", "-crl_download"]));
            cases.push(Case::new(
                &format!("crl/server{store}-{leaf}"),
                server,
                served(leaf, &[]),
                PING,
            ));
        }
    }
    matrix("crl_download_in_both_roles", &pinned(cases));
    drop(responder);
}

/// `s_client -requestCAfile`: the subjects of the file's certificates,
/// each once, in a TLS 1.3 ClientHello's `certificate_authorities`, which
/// `s_server`'s full output prints under `Acceptable server certificate CA
/// names`; none for a file without certificates, and none in TLS 1.2. A
/// file of more names than a ClientHello holds, or of names that leave its
/// extensions past their block, ends the client after it connects.
#[test]
fn client_certificate_authorities() {
    let dir = made_dir("request-ca");
    let path = |name: &str| dir.join(name).to_str().expect("utf-8 path").to_string();
    let read = |relative: &str| fs::read(fixture(relative)).expect("fixture");
    fs::write(
        path("twice.pem"),
        [
            read("chain/root.pem"),
            read("chain/intermediate.pem"),
            read("chain/root.pem"),
        ]
        .concat(),
    )
    .expect("file");
    fs::write(path("empty.pem"), b"").expect("file");
    let mut cases = Vec::new();
    for (name, server, client) in [
        (
            "two",
            vec![],
            vec!["-requestCAfile".to_string(), path("twice.pem")],
        ),
        (
            "oneline",
            strings(&["-nameopt", "oneline"]),
            vec!["-requestCAfile".to_string(), path("twice.pem")],
        ),
        (
            "empty",
            vec![],
            vec!["-requestCAfile".to_string(), path("empty.pem")],
        ),
        (
            "tls1_2",
            vec![],
            vec![
                "-requestCAfile".to_string(),
                path("twice.pem"),
                "-tls1_2".into(),
            ],
        ),
        (
            "brief",
            strings(&["-brief"]),
            vec!["-requestCAfile".to_string(), fixture("chain/root.pem")],
        ),
    ] {
        let mut server_args = identity("ed25519");
        server_args.extend(server);
        cases.push(Case::new(
            &format!("request-ca/{name}"),
            server_args,
            client,
            PING,
        ));
    }
    // Names that fill the list but leave the extensions past their block,
    // and names past the list: no ClientHello can be built, and the
    // client sends `internal_error` in the clear after connecting and ends
    // with the summary of a handshake that never began; `-msg` prints the
    // alert's record.
    for (name, count) in [("extensions-overflow", 3_120), ("list-too-long", 4_000)] {
        fs::write(path(&format!("{name}.pem")), numbered_names(count)).expect("file");
        cases.push(Case::new(
            &format!("unbuilt-hello/{name}"),
            identity("ed25519"),
            vec!["-requestCAfile".to_string(), path(&format!("{name}.pem"))],
            PING,
        ));
    }
    let mut server = identity("ed25519");
    server.push("-msg".into());
    cases.push(Case::new(
        "unbuilt-hello/list-too-long-msg",
        server,
        vec![
            "-requestCAfile".to_string(),
            path("list-too-long.pem"),
            "-msg".into(),
        ],
        PING,
    ));
    matrix("client_certificate_authorities", &pinned(cases));
}

/// `-xcert`, `-xkey`, `-xchain` and `-xchain_build`: each extended
/// certificate is checked against the peer's offer as SSL_check_chain(3)
/// does, the check printed, and those found valid alone are chosen among;
/// none valid fails a server's handshake and sends a client's no
/// certificate. In TLS 1.2 a self-signed RSA certificate the peer's
/// schemes cannot sign with is valid but never chosen; under `-strict` an
/// issuer the request names in other string types and letters matches,
/// and a client's plain certificate is held to the same check, unprinted,
/// and sent only when it passes.
#[test]
fn extended_certificates() {
    let ec = || identity("ecdsa_secp256r1_sha256");
    let x = |name: &str| {
        vec![
            "-xcert".to_string(),
            fixture(&format!("self/{name}.pem")),
            "-xkey".into(),
            fixture(&format!("self/{name}.key")),
        ]
    };
    let ml_chain = || {
        vec![
            "-xcert".to_string(),
            fixture("chain/leaf.pem"),
            "-xkey".into(),
            fixture("chain/leaf.key"),
            "-xchain".into(),
            fixture("chain/intermediate.pem"),
        ]
    };
    let p256 = || {
        vec![
            "-xcert".to_string(),
            ocsp_path("certs/resp-P-256.pem"),
            "-xkey".into(),
            ocsp_path("keys/resp-P-256.pem"),
        ]
    };
    // The OCSP fixtures' Ed25519 leaf and its `-cert_chain`, each signed by
    // its issuer with Ed25519, which no scheme of a peer's list names.
    let ed_cert_chain = || {
        vec![
            "-cert".to_string(),
            ocsp_path("certs/leaf-int.pem"),
            "-key".into(),
            ocsp_path("keys/leaf-int.pem"),
            "-cert_chain".into(),
            ocsp_path("certs/int.pem"),
        ]
    };
    let join = |parts: &[Vec<String>]| parts.concat();
    let mut cases = Vec::new();
    // The server's checks.
    for (name, server, client) in [
        (
            "one-valid",
            join(&[ec(), x("ed25519")]),
            strings(&["-brief"]),
        ),
        (
            "none-valid",
            join(&[ec(), x("ed25519")]),
            strings(&["-brief", "-sigalgs", "ecdsa_secp256r1_sha256"]),
        ),
        (
            "second-valid",
            join(&[ec(), x("ed25519"), x("rsa_pss_rsae")]),
            strings(&[
                "-brief",
                "-sigalgs",
                "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256",
            ]),
        ),
        (
            "both-valid-client-order",
            join(&[ec(), x("rsa_pss_rsae"), x("ed25519")]),
            trusting("ed25519")
                .into_iter()
                .chain(strings(&["-brief"]))
                .collect(),
        ),
        (
            "authority-signature",
            join(&[ec(), ml_chain()]),
            strings(&["-brief", "-sigalgs", "mldsa44"]),
        ),
        (
            "authority-signature-strict",
            join(&[ec(), ml_chain(), strings(&["-strict"])]),
            strings(&["-brief", "-sigalgs", "mldsa44"]),
        ),
        (
            "authority-offered",
            join(&[ec(), ml_chain()]),
            strings(&["-brief", "-sigalgs", "mldsa44:mldsa87"]),
        ),
        (
            "key-only-tls1_3",
            join(&[ec(), p256()]),
            strings(&["-brief", "-sigalgs", "ecdsa_secp256r1_sha256"]),
        ),
        (
            "signature-tls1_2",
            join(&[ec(), p256()]),
            strings(&["-brief", "-tls1_2", "-sigalgs", "ecdsa_secp256r1_sha256"]),
        ),
        (
            "signature-offered-tls1_2",
            join(&[ec(), p256()]),
            strings(&[
                "-brief",
                "-tls1_2",
                "-sigalgs",
                "ecdsa_secp256r1_sha256:ed25519",
            ]),
        ),
        (
            "curve-not-listed",
            join(&[ec(), p256()]),
            strings(&["-brief", "-groups", "x25519"]),
        ),
        (
            "self-issued-tls1_2",
            join(&[ec(), x("ecdsa_secp256r1_sha256")]),
            strings(&["-brief", "-tls1_2", "-sigalgs", "ecdsa_secp384r1_sha384"]),
        ),
        (
            "same-family-last-kept",
            join(&[
                ec(),
                x("ed25519"),
                vec![
                    "-xcert".to_string(),
                    ocsp_path("certs/leaf16.pem"),
                    "-xkey".into(),
                    ocsp_path("keys/leaf16.pem"),
                ],
            ]),
            vec![
                "-brief".to_string(),
                "-verify_return_error".into(),
                "-CAfile".into(),
                ocsp_path("certs/ca.pem"),
            ],
        ),
        (
            "curve-has-no-scheme",
            join(&[ec(), x("ecdsa_secp256r1_sha256")]),
            strings(&["-brief", "-sigalgs", "ecdsa_secp384r1_sha384"]),
        ),
        (
            "valid-without-sign-tls1_2",
            join(&[
                identity("ed25519"),
                x("rsa_pss_rsae"),
                x("ecdsa_secp256r1_sha256"),
            ]),
            strings(&["-brief", "-tls1_2", "-sigalgs", "ECDSA+SHA256"]),
        ),
        (
            "valid-without-sign-alone-tls1_2",
            join(&[identity("ed25519"), x("rsa_pss_rsae")]),
            strings(&["-brief", "-tls1_2", "-sigalgs", "ECDSA+SHA256"]),
        ),
        (
            "nameopt",
            join(&[ec(), x("ed25519"), strings(&["-nameopt", "oneline"])]),
            strings(&["-brief"]),
        ),
    ] {
        cases.push(Case::new(
            &format!("xcert/server-{name}"),
            server,
            client,
            PING,
        ));
    }
    // Chains sent, built and refused.
    let bundle_dir = made_dir("xcert");
    let bundle = bundle_dir.join("bundle.pem");
    fs::write(
        &bundle,
        [
            fs::read(fixture("chain/intermediate.pem")).expect("int"),
            fs::read(fixture("chain/root.pem")).expect("root"),
        ]
        .concat(),
    )
    .expect("bundle");
    let bundle = bundle.to_str().expect("utf-8 path").to_string();
    // A certificate whose subject is the ML-DSA root's name as RFC 5280
    // section 7.1 compares names, written otherwise: a PrintableString in
    // capitals where the root's is a UTF8String in small letters.
    let root_named_otherwise = bundle_dir.join("root-named-otherwise.pem");
    fs::write(
        &root_named_otherwise,
        self_signed_as(Name::from_attributes([(
            oxi_ssl::x509::name::attribute::COMMON_NAME,
            AttributeValue::Printable("OXI-SSL-TEST-ROOT".into()),
        )]))
        .to_pem(),
    )
    .expect("certificate");
    let root_named_otherwise = root_named_otherwise
        .to_str()
        .expect("utf-8 path")
        .to_string();
    let leaf_x = || {
        vec![
            "-xcert".to_string(),
            fixture("chain/leaf.pem"),
            "-xkey".into(),
            fixture("chain/leaf.key"),
        ]
    };
    let root_client = vec!["-CAfile".to_string(), fixture("chain/root.pem")];
    for (name, server) in [
        (
            "auto-chain",
            join(&[ec(), leaf_x(), vec!["-CAfile".into(), bundle.clone()]]),
        ),
        (
            "chain-built",
            join(&[
                ec(),
                leaf_x(),
                vec!["-xchain_build".into(), "-CAfile".into(), bundle.clone()],
            ]),
        ),
        (
            "chain-unbuilt",
            join(&[ec(), leaf_x(), strings(&["-xchain_build"])]),
        ),
    ] {
        cases.push(Case::new(
            &format!("xcert/server-{name}"),
            server,
            root_client.clone(),
            PING,
        ));
    }
    // The client's checks, against the server's request.
    for (name, server, client) in [
        (
            "issuer-named",
            strings(&["-verify", "5", "-CAfile"])
                .into_iter()
                .chain([fixture("chain/root.pem")])
                .collect(),
            join(&[strings(&["-brief"]), ml_chain()]),
        ),
        (
            "issuer-not-named",
            strings(&["-verify", "5", "-CAfile"])
                .into_iter()
                .chain([fixture("bad/stranger-root.pem")])
                .collect(),
            join(&[strings(&["-brief"]), ml_chain()]),
        ),
        (
            "issuer-not-named-strict",
            strings(&["-verify", "5", "-CAfile"])
                .into_iter()
                .chain([fixture("bad/stranger-root.pem")])
                .collect(),
            join(&[strings(&["-brief", "-strict"]), ml_chain()]),
        ),
        (
            "issuer-named-otherwise-strict",
            vec![
                "-verify".to_string(),
                "5".into(),
                "-CAfile".into(),
                root_named_otherwise.clone(),
            ],
            join(&[strings(&["-brief", "-strict"]), ml_chain()]),
        ),
        (
            "none-valid",
            strings(&["-verify", "5", "-client_sigalgs", "ecdsa_secp256r1_sha256"]),
            join(&[strings(&["-brief"]), x("ed25519"), ec()]),
        ),
        (
            "type-tls1_3",
            strings(&["-verify", "5"]),
            join(&[strings(&["-brief"]), p256()]),
        ),
        (
            "type-tls1_2",
            strings(&["-verify", "5"]),
            join(&[strings(&["-brief", "-tls1_2"]), p256()]),
        ),
        (
            "plain-strict",
            vec![
                "-verify".to_string(),
                "5".into(),
                "-CAfile".into(),
                ocsp_path("certs/ca.pem"),
            ],
            join(&[strings(&["-brief", "-strict"]), ed_cert_chain()]),
        ),
        (
            "plain-strict-tls1_2",
            vec![
                "-Verify".to_string(),
                "5".into(),
                "-CAfile".into(),
                ocsp_path("certs/ca.pem"),
            ],
            join(&[strings(&["-brief", "-strict"]), ed_cert_chain()]),
        ),
        (
            "plain-strict-self-signed-tls1_2",
            strings(&["-verify", "5"]),
            join(&[strings(&["-brief", "-strict"]), identity("ed25519")]),
        ),
        (
            "plain-strict-rsa-pss",
            strings(&["-verify", "5"]),
            join(&[strings(&["-brief", "-strict"]), identity("rsa_pss_pss")]),
        ),
        (
            "plain-strict-rsa-tls1_2",
            strings(&["-verify", "5", "-client_sigalgs", "ECDSA+SHA256"]),
            join(&[strings(&["-brief", "-strict"]), identity("rsa_pss_rsae")]),
        ),
        (
            "valid-without-sign-tls1_2",
            strings(&["-verify", "5", "-tls1_2", "-client_sigalgs", "ECDSA+SHA256"]),
            join(&[
                strings(&["-brief"]),
                x("rsa_pss_rsae"),
                x("ecdsa_secp256r1_sha256"),
            ]),
        ),
        (
            "not-asked",
            vec![],
            join(&[strings(&["-brief"]), x("ed25519")]),
        ),
    ] {
        let mut server_args = identity("ed25519");
        server_args.push("-brief".into());
        server_args.extend(server);
        cases.push(Case::new(
            &format!("xcert/client-{name}"),
            server_args,
            client,
            PING,
        ));
    }
    matrix("extended_certificates", &pinned(cases));
}

/// `count` certificates of one key whose subjects are the common names
/// `n00000`, `n00001`, ..., 21 bytes each in a `certificate_authorities`
/// list, as PEM: one is signed and the others are its DER with the name's
/// digits changed, as `-requestCAfile` reads subjects and checks no
/// signature.
fn numbered_names(count: usize) -> Vec<u8> {
    let issuer = Name::from_attributes([(
        oxi_ssl::x509::name::attribute::COMMON_NAME,
        AttributeValue::Utf8("issuer".into()),
    )]);
    let subject = Name::from_attributes([(
        oxi_ssl::x509::name::attribute::COMMON_NAME,
        AttributeValue::Utf8("n00000".into()),
    )]);
    let key =
        oxi_ssl::pkcs::PrivateKey::from(oxi_ssl::pkey::ed25519::SigningKey::from_seed(&[8; 32]));
    let validity = oxi_ssl::x509::Validity::new(
        oxi_ssl::asn1::DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        oxi_ssl::asn1::DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    let der = oxi_ssl::x509::CertificateBuilder::new(
        1u64.into(),
        issuer,
        validity,
        subject,
        &key.public_key(),
    )
    .sign_deterministic(
        &key,
        oxi_ssl::x509::Algorithm::for_key(key.algorithm(), None).expect("Ed25519"),
    )
    .expect("signs")
    .to_der()
    .to_vec();
    let at = der
        .windows(6)
        .position(|window| window == b"n00000")
        .expect("the name")
        + 1;
    let mut pem = Vec::new();
    for index in 0..count {
        let mut copy = der.clone();
        copy[at..at + 5].copy_from_slice(format!("{index:05}").as_bytes());
        let certificate = oxi_ssl::x509::Certificate::from_der(&copy).expect("DER");
        pem.extend(certificate.to_pem().into_bytes());
    }
    pem
}

/// A self-signed Ed25519 certificate named `name`.
fn self_signed_as(name: Name) -> oxi_ssl::x509::Certificate {
    let key =
        oxi_ssl::pkcs::PrivateKey::from(oxi_ssl::pkey::ed25519::SigningKey::from_seed(&[7; 32]));
    let validity = oxi_ssl::x509::Validity::new(
        oxi_ssl::asn1::DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        oxi_ssl::asn1::DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    oxi_ssl::x509::CertificateBuilder::new(
        1u64.into(),
        name.clone(),
        validity,
        name,
        &key.public_key(),
    )
    .sign_deterministic(
        &key,
        oxi_ssl::x509::Algorithm::for_key(key.algorithm(), None).expect("Ed25519"),
    )
    .expect("signs")
}

/// A TLS 1.3 session of `suite`, written now by `oracle`'s client from
/// its server, for `-psk_session`, whose server passes over a session past
/// its timeout of two hours.
fn fresh_session(oracle: &Path, suite: &str) -> String {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli_s_client_server-psk-sessions");
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.push("-tls1_3".into());
    let case = Case {
        name: format!("fresh-{suite}"),
        server,
        clients: vec![saving(strings(&["-ciphersuites", suite]), "fresh.pem")],
        both: true,
        listening: true,
    };
    let ran = run(&case, oracle, oracle, oracle, &dir, "oracle");
    let file = ran
        .sessions
        .first()
        .unwrap_or_else(|| panic!("no session of {suite}"));
    file.to_str().expect("utf-8 path").to_string()
}

/// `args` and `arg` after them.
fn with_arg(args: &[String], arg: &str) -> Vec<String> {
    let mut args = args.to_vec();
    args.push(arg.into());
    args
}

/// A client that writes its last session to `file` and stays until it
/// has. In TLS 1.3 that is at the first ticket; [`Client::printing`] makes
/// it stay for the rest.
fn saving(mut args: Vec<String>, file: &'static str) -> Client {
    args.extend(strings(&["-sess_out", file]));
    Client::new(args, Some(file))
}

/// The session lines part A left: `-no_ticket`'s stateful TLS 1.3 tickets
/// and its TLS 1.2 session IDs, resumed twice; the server cache's
/// `-no_cache`, `-id_prefix` and `-context`; `-recv_max_early_data` apart
/// from `-max_early_data`, taken and skipped; and `-psk_session`, a
/// session file as the TLS 1.3 key under its suite's hash, beside and
/// without a certificate, of the wrong hash, beside `-psk`, and under
/// another identity.
#[test]
fn sessions_tickets_and_the_server_cache() {
    let Some(oracle) = oracles().into_iter().next() else {
        eprintln!("SKIP sessions_tickets_and_the_server_cache: no `openssl` oracle");
        return;
    };
    let mut cases = Vec::new();
    let pin13 = ["-ciphersuites", "TLS_AES_256_GCM_SHA384"];
    let pin12 = ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"];
    let client = |extra: &[&str], pin: &[&str]| {
        let mut args = trusting("ecdsa_secp256r1_sha256");
        args.extend(strings(extra));
        args.extend(strings(pin));
        args
    };
    for (version, pin) in [("-tls1_3", &pin13), ("-tls1_2", &pin12)] {
        for (name, extra) in [
            ("no-ticket", &["-no_ticket"][..]),
            ("no-cache", &["-no_cache"][..]),
            ("id-prefix", &["-no_ticket", "-id_prefix", "abc"][..]),
        ] {
            let mut server = identity("ecdsa_secp256r1_sha256");
            server.push(version.into());
            server.extend(strings(extra));
            // A TLS 1.3 client stays for the tickets that follow; a resumed
            // TLS 1.2 session gives no new one to write.
            let again = client(&["-sess_in", "cache-session.pem"], pin);
            let later = |file| match version {
                "-tls1_3" => saving(again.clone(), file),
                _ => Client::new(again.clone(), None),
            };
            // The first client prints a TLS 1.3 server's two tickets.
            let tickets = if version == "-tls1_3" { 2 } else { 0 };
            cases.push(Case {
                name: format!("cache/{name}{version}"),
                server,
                clients: vec![
                    saving(client(&[], pin), "cache-session.pem").printing(tickets),
                    later("cache-session-2.pem"),
                    later("cache-session-3.pem"),
                ],
                both: true,
                listening: true,
            });
        }
    }
    // A cache that is off: TLS 1.3 sends no ticket under `-no_ticket`,
    // and TLS 1.2 no session ID to a client that takes no ticket.
    for (name, version, client_extra, pin) in [
        ("no-ticket-no-cache-tls1_3", "-tls1_3", &[][..], &pin13),
        (
            "no-cache-tls1_2-no-ticket",
            "-tls1_2",
            &["-no_ticket"][..],
            &pin12,
        ),
    ] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&[version, "-no_ticket", "-no_cache"]));
        // 3.5.10's TLS 1.3 server still sends its two stateful tickets, so
        // the client stays for them; 4.1.1's sends none, and the client
        // waits its start-up time in vain.
        let one = match version {
            "-tls1_3" => saving(client(client_extra, pin), "cache-off-session.pem").printing(2),
            _ => Client::new(client(client_extra, pin), None),
        };
        cases.push(Case {
            name: format!("cache/{name}"),
            server,
            clients: vec![one],
            both: true,
            listening: true,
        });
    }
    // A prefix of 32 bytes leaves one session ID: the next fails with
    // internal_error, and in TLS 1.3 each connection's second ticket does.
    for (version, pin) in [("-tls1_2", &pin12), ("-tls1_3", &pin13)] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&[
            version,
            "-no_ticket",
            "-id_prefix",
            "0123456789abcdef0123456789abcdef",
        ]));
        // A TLS 1.3 client stays for the ticket and the alert after it,
        // past its stdin's end, which on a busy machine could come first.
        let one = match version {
            "-tls1_3" => saving(client(&["-ign_eof"], pin), "prefix-session.pem"),
            _ => Client::new(client(&[], pin), None),
        };
        cases.push(Case {
            name: format!("cache/id-prefix-32{version}"),
            server,
            clients: vec![one.clone(), one],
            both: true,
            listening: true,
        });
    }
    // The session ID context: on the `-www` page, and one over 32 bytes,
    // which fails each connection before a byte of TLS.
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&[
        "-www",
        "-tls1_3",
        "-num_tickets",
        "0",
        "-context",
        "abc",
    ]));
    // The page describes the client's offer, so oxi-ssl plays the server
    // alone.
    let mut case = Case::new(
        "cache/context-www",
        server,
        client(&["-ign_eof"], &pin13),
        HTTP_REQUEST,
    );
    case.both = false;
    cases.push(case);
    for (name, extra) in [
        ("context-too-long", &[][..]),
        ("context-too-long-www", &["-www"][..]),
    ] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-context", "0123456789abcdef0123456789abcdefX"]));
        server.extend(strings(extra));
        cases.push(Case::new(
            &format!("cache/{name}"),
            server,
            client(&[], &pin13),
            PING,
        ));
    }
    // -recv_max_early_data apart from -max_early_data: 11 bytes taken over
    // a limit of 5 and within one of 11; refused and skipped within the
    // limit and its allowance, and over a limit of 0; allowed by tickets
    // that the server refuses without -early_data; and a stateful ticket,
    // which a server that takes 0-RTT data resumes once.
    let early = early_file().to_str().expect("utf-8").to_string();
    // (name, server options, whether the resumed handshake ends early, so
    // that no ticket follows, and whether a third client replays it).
    for (name, extra, ends, replay) in [
        (
            "taken-over",
            &["-early_data", "-recv_max_early_data", "5"][..],
            true,
            false,
        ),
        (
            "taken-within",
            &["-early_data", "-recv_max_early_data", "11"][..],
            false,
            false,
        ),
        (
            "refused-skipped",
            &["-max_early_data", "16384", "-recv_max_early_data", "5"][..],
            false,
            false,
        ),
        (
            "refused-over",
            &["-max_early_data", "16384", "-recv_max_early_data", "0"][..],
            true,
            false,
        ),
        ("advertised", &["-max_early_data", "100"][..], false, false),
        (
            "stateful-once",
            &["-early_data", "-no_ticket"][..],
            false,
            true,
        ),
    ] {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", "-tls1_3"]));
        server.extend(strings(extra));
        let resumed = client(
            &["-sess_in", "early-session.pem", "-early_data", &early],
            &pin13,
        );
        // A handshake the server ends once it has read too much 0-RTT
        // data, after its flight: the client stays past its stdin's end
        // for that alert, which a client that left at stdin's end could
        // miss on a busy machine.
        let second = match ends {
            true => Client::new(with_arg(&resumed, "-ign_eof"), None),
            false => saving(resumed.clone(), "early-session-2.pem"),
        };
        // The first client, and a third whose replayed stateful ticket
        // gets a full handshake, print the server's two tickets.
        let mut clients = vec![
            saving(client(&[], &pin13), "early-session.pem").printing(2),
            second,
        ];
        if replay {
            clients.push(saving(resumed, "early-session-3.pem").printing(2));
        }
        cases.push(Case {
            name: format!("recv-early/{name}"),
            server,
            clients,
            both: true,
            listening: true,
        });
    }
    // -psk_session: a session of TLS_AES_256_GCM_SHA384 as the TLS 1.3
    // key, without and beside a certificate; one of a SHA-256 suite, which
    // a server without a certificate refuses under the client's first
    // suite and takes under a SHA-256 one, and one with a certificate
    // passes over; beside -psk, whose SHA-256 suites come first; under
    // another identity; and -psk alone under SHA-384, which a server
    // without a certificate prefers against and then refuses.
    // Each client offers the SHA-384 suite first, as the oracle's does, and
    // the SHA-256 one after it.
    let tls13 = fresh_session(&oracle.path, "TLS_AES_256_GCM_SHA384");
    let psk13 = fresh_session(&oracle.path, "TLS_AES_128_GCM_SHA256");
    let order = [
        "-ciphersuites",
        "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
    ];
    let session = |file: &str| strings(&["-psk_session", file]);
    let offering = |file: &str| {
        let mut args = session(file);
        args.extend(strings(&order));
        args
    };
    let nocert = |extra: &[String]| {
        let mut server = strings(&["-nocert"]);
        server.extend(extra.iter().cloned());
        server
    };
    let certified = |extra: &[String]| {
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(extra.iter().cloned());
        server
    };
    let with = |mut args: Vec<String>, extra: &[&str]| {
        args.extend(strings(extra));
        args
    };
    let defaults = [
        "-ciphersuites",
        "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
    ];
    for (name, server, client) in [
        (
            "sha256-nocert-refused",
            nocert(&session(&psk13)),
            offering(&psk13),
        ),
        (
            "beside-psk",
            nocert(&with(session(&tls13), &["-psk", PSK])),
            offering(&tls13),
        ),
        (
            "other-identity",
            nocert(&with(session(&tls13), &["-psk_identity", "someone"])),
            offering(&tls13),
        ),
        (
            "psk-sha384-nocert",
            nocert(&strings(&["-tls1_3", "-psk", PSK])),
            strings(&["-psk", PSK, "-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
        ),
    ] {
        cases.push(Case::new(
            &format!("psk-session/{name}"),
            server,
            client,
            PING,
        ));
    }
    // A handshake that completes is followed by the server's tickets, which
    // its client stays for.
    for (name, server, client) in [
        ("sha384-nocert", nocert(&session(&tls13)), offering(&tls13)),
        ("sha384", certified(&session(&tls13)), offering(&tls13)),
        // `-brief` names the session's certificate as the client's, and
        // the session's verify result.
        (
            "sha384-nocert-brief",
            nocert(&with(session(&tls13), &["-brief"])),
            with(offering(&tls13), &["-brief"]),
        ),
        (
            "sha384-brief",
            certified(&with(session(&tls13), &["-brief"])),
            with(offering(&tls13), &["-brief"]),
        ),
        // The client's default suites, ChaCha20-Poly1305 first in
        // oxi-ssl's, which puts the key's hash first; the server's are
        // named, the same three.
        (
            "sha384-default-nocert",
            nocert(&with(session(&tls13), &defaults)),
            session(&tls13),
        ),
        (
            "sha384-default",
            certified(&with(session(&tls13), &defaults)),
            session(&tls13),
        ),
        (
            "sha256-nocert",
            nocert(&session(&psk13)),
            with(
                session(&psk13),
                &["-ciphersuites", "TLS_AES_128_GCM_SHA256"],
            ),
        ),
        (
            "sha256-passed-over",
            certified(&session(&psk13)),
            offering(&psk13),
        ),
    ] {
        // A brief client prints no tickets.
        let tickets = if client.iter().any(|arg| arg == "-brief") {
            0
        } else {
            2
        };
        cases.push(Case {
            name: format!("psk-session/{name}"),
            server,
            clients: vec![saving(client, "psk-session-out.pem").printing(tickets)],
            both: true,
            listening: true,
        });
    }
    matrix("sessions_tickets_and_the_server_cache", &cases);
}

/// The TLS library's server with its defaults, ChaCha20-Poly1305 first
/// (ADR 0011), and a session file's SHA-384 key as its only key, against
/// both oracles' `s_client -psk_session`: it chooses a suite of the key's
/// hash and resumes, where it once chose ChaCha20-Poly1305 and, with no
/// certificate to fall back on, refused the key.
#[test]
fn the_library_s_default_server_runs_a_sha_384_external_key() {
    use oxi_ssl::tls::{CipherSuite, ExternalPsk, ProtocolVersion, ServerConfig};
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = oracles();
    if found.is_empty() {
        eprintln!(
            "SKIP the_library_s_default_server_runs_a_sha_384_external_key: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    for oracle in &found {
        let file = fresh_session(&oracle.path, "TLS_AES_256_GCM_SHA384");
        let pem = fs::read(&file).expect("session file");
        let block = oxi_ssl::pem::decode(&pem).expect("PEM");
        let mut outer = oxi_ssl::asn1::Reader::new(block.contents());
        let mut session = outer.read_sequence().expect("a session");
        session.read::<u64>().expect("format");
        session.read::<u64>().expect("version");
        session.read::<oxi_ssl::asn1::OctetString>().expect("suite");
        session.read::<oxi_ssl::asn1::OctetString>().expect("ID");
        let master = session
            .read::<oxi_ssl::asn1::OctetString>()
            .expect("master secret");
        let key = ExternalPsk::with_suite(
            b"Client_identity",
            master.as_bytes(),
            CipherSuite::Aes256GcmSha384,
        )
        .expect("a key");
        let config = ServerConfig::builder(Vec::new())
            .protocol_versions(&[ProtocolVersion::Tls13])
            .tls13_psk(key)
            .build()
            .expect("a server of its key alone");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listens");
        let port = listener.local_addr().expect("address").port();
        let server = serve_once(listener, std::sync::Arc::new(config));
        let output = command(&oracle.path)
            .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
            .args(["-brief", "-psk_session", &file])
            .stdin(Stdio::null())
            .output_in_time()
            .expect("s_client runs");
        let _ = server.join();
        let err = readable(&output.stderr);
        // The server holds no certificate, so a handshake that completes
        // ran on the key.
        assert!(
            output.status.success() && err.contains("Ciphersuite: TLS_AES_256_GCM_SHA384"),
            "{}: {:?} {err}",
            oracle.version,
            output.status.code()
        );
    }
}

/// A TLS 1.3 session file of TLS_AES_256_GCM_SHA384 begun now, for
/// `-psk_session`: `master` as its master secret, and `timeout`.
fn session_file(name: &str, master: &[u8], timeout: u64) -> String {
    let mut w = oxi_ssl::asn1::Writer::new();
    w.sequence(|w| {
        w.write(&1u64);
        w.write(&0x0304u64);
        w.write(&oxi_ssl::asn1::OctetString::new(&[0x13, 0x02]));
        w.write(&oxi_ssl::asn1::OctetString::new(&[]));
        w.write(&oxi_ssl::asn1::OctetString::new(master));
        w.explicit(1, |w| w.write(&unix_now().0));
        w.explicit(2, |w| w.write(&timeout));
    });
    let pem = oxi_ssl::pem::encode("SSL SESSION PARAMETERS", &w.into_vec());
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::write(&path, pem.as_bytes()).expect("session file");
    path.to_str().expect("utf-8 path").to_string()
}

/// The sessions review's fixes, beside the SHA-384 `-psk_session` key
/// under the default suites in `sessions_tickets_and_the_server_cache`:
/// `-early_data` under a session made for a name the server acknowledged
/// other than the one sent, the same name, and a server that acknowledged
/// none; `-early_data` past what the session allows, each chunk sent whole
/// or not at all; a ticket used up by a ClientHello the server answers
/// with a HelloRetryRequest; the cache's counters once stateful tickets
/// overfill it; and `-psk_session` files at the bounds both oracles read
/// them to.
#[test]
fn sessions_review_fixes() {
    let mut cases = Vec::new();
    let brief = |name: &str, extra: &[&str]| {
        let mut args = identity(name);
        args.extend(strings(&["-brief", "-tls1_3"]));
        args.extend(strings(extra));
        args
    };
    let trusted = |extra: &[&str]| {
        let mut args = trusting("ecdsa_secp256r1_sha256");
        args.push("-brief".into());
        args.extend(strings(extra));
        args
    };
    // 0-RTT data under a session another name made: refused before the
    // ClientHello; the same name, and a server that acknowledged none.
    let early = early_file().to_str().expect("utf-8").to_string();
    let second = [
        "-cert2".to_string(),
        fixture("self/ecdsa_secp256r1_sha256.pem"),
        "-key2".to_string(),
        fixture("self/ecdsa_secp256r1_sha256.key"),
    ];
    for (name, acknowledges, to) in [
        ("other-name", true, "bar.example"),
        ("same-name", true, "foo.example"),
        ("unacknowledged", false, "bar.example"),
    ] {
        let mut server = brief("ecdsa_secp256r1_sha256", &["-early_data"]);
        if acknowledges {
            server.extend(strings(&["-servername", "foo.example"]));
            server.extend(second.iter().cloned());
        }
        let first = trusted(&["-servername", "foo.example"]);
        let again = trusted(&[
            "-servername",
            to,
            "-sess_in",
            "sni-session.pem",
            "-early_data",
            &early,
        ]);
        cases.push(Case {
            name: format!("early-sni/{name}"),
            server,
            clients: vec![saving(first, "sni-session.pem"), Client::new(again, None)],
            both: true,
            listening: true,
        });
    }
    // 201 bytes under a session of 200: the oracle's client sends none of
    // the chunk and ends with internal_error.
    let over = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli_s_client_server-early-201.txt");
    fs::write(&over, [b'x'; 201]).expect("early data file");
    let over = over.to_str().expect("utf-8").to_string();
    cases.push(Case {
        name: "early-over/201-of-200".to_string(),
        server: brief(
            "ecdsa_secp256r1_sha256",
            &["-early_data", "-max_early_data", "200"],
        ),
        clients: vec![
            saving(trusted(&[]), "over-session.pem"),
            Client::new(
                trusted(&["-sess_in", "over-session.pem", "-early_data", &over]),
                None,
            ),
        ],
        both: true,
        listening: true,
    });
    // The same two failures in full output: the summary names the
    // session the data went under, its suite and certificate, the group of
    // the client's first share, and, for a chunk too many, a refusal; the
    // first client pins the suite, which oxi-ssl's would otherwise choose
    // otherwise.
    let full = |extra: &[&str]| {
        let mut args = trusting("ecdsa_secp256r1_sha256");
        args.extend(strings(&["-ciphersuites", "TLS_AES_256_GCM_SHA384"]));
        args.extend(strings(extra));
        args
    };
    let mut server = brief(
        "ecdsa_secp256r1_sha256",
        &["-early_data", "-servername", "foo.example"],
    );
    server.extend(second.iter().cloned());
    cases.push(Case {
        name: "early-full/other-name".to_string(),
        server,
        clients: vec![
            saving(full(&["-servername", "foo.example"]), "sni-full.pem").printing(2),
            Client::new(
                full(&[
                    "-servername",
                    "bar.example",
                    "-sess_in",
                    "sni-full.pem",
                    "-early_data",
                    &early,
                ]),
                None,
            ),
        ],
        both: true,
        listening: true,
    });
    cases.push(Case {
        name: "early-full/201-of-200".to_string(),
        server: brief(
            "ecdsa_secp256r1_sha256",
            &["-early_data", "-max_early_data", "200"],
        ),
        clients: vec![
            saving(full(&[]), "over-full.pem").printing(2),
            Client::new(
                full(&["-sess_in", "over-full.pem", "-early_data", &over]),
                None,
            ),
        ],
        both: true,
        listening: true,
    });
    // A HelloRetryRequest for another group: the first ClientHello used
    // the ticket up, so the second gets a full handshake.
    cases.push(Case {
        name: "early-once/hello-retry".to_string(),
        server: brief(
            "ecdsa_secp256r1_sha256",
            &["-early_data", "-groups", "P-256"],
        ),
        clients: vec![
            saving(trusted(&[]), "retry-session.pem"),
            saving(
                trusted(&["-sess_in", "retry-session.pem", "-early_data", &early]),
                "retry-session-2.pem",
            ),
        ],
        both: true,
        listening: true,
    });
    // 13 connections of 10 stateful tickets each: the oracle's cache holds
    // 127 and counts 3 overflows. The server's full output prints the
    // counters; the clients are brief, so that none prints the tickets
    // that arrive before its stdin ends, which turns on timing.
    let mut server = identity("ecdsa_secp256r1_sha256");
    server.extend(strings(&["-tls1_3", "-no_ticket", "-num_tickets", "10"]));
    let client = trusted(&["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]);
    cases.push(Case {
        name: "counters/overflow-tls1_3".to_string(),
        server,
        clients: (0..13).map(|_| Client::new(client.clone(), None)).collect(),
        both: true,
        listening: true,
    });
    // `-early_data` on a server: a handshake that fails before the 0-RTT
    // data ends, or before a TLS 1.3 server's first flight, says `Error
    // reading early data`, and so does any TLS 1.2 one; a TLS 1.3 one that
    // fails after, at the client's certificate, says `ERROR`.
    let refused_client = {
        let mut args = strings(&["-Verify", "1", "-verify_return_error", "-CAfile"]);
        args.push(fixture("bad/stranger-root.pem"));
        args
    };
    for (name, server_extra, client) in [
        (
            "no-suite-tls1_3",
            strings(&["-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
            strings(&["-brief", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]),
        ),
        (
            "no-suite-tls1_2",
            strings(&["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]),
            strings(&["-brief", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"]),
        ),
        // In TLS 1.3 the server refuses the certificate after the client's
        // handshake has ended, so the client waits for that alert rather
        // than racing it to the end of stdin.
        (
            "refused-certificate-tls1_3",
            refused_client.clone(),
            [strings(&["-brief", "-ign_eof"]), identity("ed25519")].concat(),
        ),
        (
            "refused-certificate-tls1_2",
            refused_client.clone(),
            [strings(&["-brief"]), identity("ed25519")].concat(),
        ),
    ] {
        let version = if name.ends_with("tls1_2") {
            "-tls1_2"
        } else {
            "-tls1_3"
        };
        let mut server = identity("ecdsa_secp256r1_sha256");
        server.extend(strings(&["-brief", "-early_data", version]));
        server.extend(server_extra);
        let mut client = client;
        client.push(version.into());
        cases.push(Case::new(
            &format!("early-read/{name}"),
            server,
            client,
            PING,
        ));
    }
    // `-sess_in` with a field at an edge both oracles' clients read: a
    // start time of 0, which is now, and a group past 16 bits or of no
    // name, which neither oracle's client uses, so each resumes; and a
    // lifetime hint of 0, which ends a TLS 1.3 ticket and is none in TLS
    // 1.2.
    for (name, tag, value) in [
        ("time-0", 1, 0),
        ("hint-0", 9, 0),
        ("group-65536", 19, 65_536),
        ("group-unnamed", 19, 0x1234),
    ] {
        for (version, pin) in [
            ("-tls1_3", ["-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
            ("-tls1_2", ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"]),
        ] {
            let mut server = identity("ecdsa_secp256r1_sha256");
            server.extend(strings(&["-brief", version]));
            let client = |extra: &[&str]| {
                let mut args = trusting("ecdsa_secp256r1_sha256");
                args.extend(strings(&[version, pin[0], pin[1]]));
                args.extend(strings(extra));
                args
            };
            // Brief, so that it prints no ticket, which 3.5.10's server
            // does not send after resuming and 4.1.1's sends as the client
            // ends; a resumption prints no `Hash used` or `Signature type`.
            let mut edited = Client::new(client(&["-brief", "-sess_in", "edited.pem"]), None);
            edited.edit = Some(Edit {
                from: "edge-session.pem",
                to: "edited.pem",
                tag,
                value,
            });
            // The first client prints a TLS 1.3 server's two tickets,
            // and stays until it has; TLS 1.2's session comes in the
            // handshake.
            let tickets = if version == "-tls1_3" { 2 } else { 0 };
            cases.push(Case {
                name: format!("sess-in/{name}{version}"),
                server,
                clients: vec![
                    saving(client(&[]), "edge-session.pem").printing(tickets),
                    edited,
                ],
                both: true,
                listening: true,
            });
        }
    }
    // Master secrets of 0, 512 and 513 bytes, and a timeout of 2^63.
    let files = [
        ("master-0", session_file("psk-master-0.pem", &[], 86_400)),
        (
            "master-512",
            session_file("psk-master-512.pem", &[7; 512], 86_400),
        ),
        (
            "master-513",
            session_file("psk-master-513.pem", &[7; 513], 86_400),
        ),
        (
            "timeout-2-63",
            session_file("psk-timeout.pem", &[7; 48], 1 << 63),
        ),
    ];
    for (name, file) in files {
        cases.push(Case::new(
            &format!("psk-bounds/{name}"),
            strings(&["-brief", "-tls1_3", "-nocert", "-psk_session", &file]),
            strings(&[
                "-brief",
                "-tls1_3",
                "-psk_session",
                &file,
                "-ciphersuites",
                "TLS_AES_256_GCM_SHA384",
            ]),
            PING,
        ));
    }
    matrix("sessions_review_fixes", &cases);
}
