//! Every command that takes `-provider`, run under the base provider alone
//! through `oxi-ssl` and each 4.1 oracle, to hold ADR 0012's reading: a
//! command fails where 4.1.1, with its base provider alone, fails.
//!
//! The base provider alone reads only unencrypted PKCS#8 keys of the
//! families 4.1.1 holds without a key manager, loads no certificate's
//! public key, and fetches no algorithm, SHA-1 included. Each row of
//! [`ROWS`] is a command line naming `-provider base` and no other
//! provider; a run compares the exit status, stdout and stderr without the
//! oracle's error-stack lines, and every file written in the run's folder,
//! which holds the corpus fixtures the line names and no OpenSSL
//! configuration. A command that takes `-provider` and has no row fails
//! [`every_command_that_takes_a_provider_has_a_row`], so a command added
//! later is checked too.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use oxi_ssl_conformance::{BUILD_DEADLINE, CommandDeadline, Oracle, oracles};

/// Commands that take `-provider` and have no row, with why.
const UNCHECKED: &[(&str, &str)] = &[(
    "list",
    "lists show what oxi-ssl has (ADR 0012), so its base-provider line stays pending",
)];

/// How long one run may take: none generates anything, so a run that
/// goes on has stopped failing where the oracle fails.
const RUN_DEADLINE: Duration = Duration::from_secs(60);

/// How many rows run at once.
const THREADS: usize = 4;

/// The empty configuration file every run reads, as the corpus is
/// recorded with no configuration.
const NO_CONFIG: &str = ".empty.cnf";

/// The command lines, by command: the eight commands the third release
/// audit found first, then the rest in name order.
const ROWS: &[&[&str]] = &[
    &[
        "verify",
        "-provider",
        "base",
        "-CAfile",
        "verify/root.pem",
        "-untrusted",
        "verify/int.pem",
        "-attime",
        "1780272000",
        "verify/leaf.pem",
    ],
    &[
        "verify",
        "-provider",
        "base",
        "-CAfile",
        "verify/root.pem",
        "verify/root.pem",
    ],
    &[
        "verify",
        "-provider",
        "base",
        "-CAfile",
        "verify/root.pem",
        "-attime",
        "1780272000",
        "verify/int.pem",
    ],
    &["verify", "-provider", "base", "verify/leaf.pem"],
    &[
        "verify",
        "-provider",
        "base",
        "-no-CAfile",
        "-no-CApath",
        "-no-CAstore",
        "verify/leaf.pem",
    ],
    &[
        "verify",
        "-provider",
        "base",
        "-partial_chain",
        "-CAfile",
        "verify/leaf.pem",
        "verify/leaf.pem",
    ],
    &[
        "verify",
        "-provider",
        "base",
        "-CAfile",
        "verify/root.pem",
        "-untrusted",
        "verify/int.pem",
        "verify/leaf.pem",
        "verify/int.pem",
    ],
    &[
        "verify",
        "-provider",
        "base",
        "-show_chain",
        "-CAfile",
        "verify/root.pem",
        "-untrusted",
        "verify/int.pem",
        "verify/leaf.pem",
    ],
    &[
        "verify",
        "-provider",
        "base",
        "-CAfile",
        "verify/self.pem",
        "verify/self.pem",
    ],
    &[
        "verify",
        "-provider",
        "base",
        "-CAfile",
        "verify/root.pem",
        "verify/garbage.pem",
    ],
    &[
        "verify",
        "-provider",
        "base",
        "-CAfile",
        "verify/root.pem",
        "-CRLfile",
        "verify/crl/int.crl.der",
        "-crl_check",
        "verify/int.pem",
    ],
    &[
        "ocsp",
        "-provider",
        "base",
        "-respin",
        "ocsp/responses/ca.der",
        "-noverify",
        "-resp_text",
    ],
    &[
        "ocsp",
        "-provider",
        "base",
        "-respin",
        "ocsp/responses/ca.der",
        "-noverify",
    ],
    &[
        "ocsp",
        "-provider",
        "base",
        "-respin",
        "ocsp/responses/ca.der",
        "-CAfile",
        "ocsp/certs/ca.pem",
    ],
    &[
        "ocsp",
        "-provider",
        "base",
        "-reqin",
        "ocsp/requests/plain.der",
        "-req_text",
    ],
    &[
        "ocsp",
        "-provider",
        "base",
        "-reqin",
        "ocsp/requests/signed.der",
        "-req_text",
    ],
    &[
        "ocsp",
        "-provider",
        "base",
        "-issuer",
        "ocsp/certs/ca.pem",
        "-cert",
        "ocsp/certs/leaf16.pem",
        "-reqout",
        "r.der",
    ],
    &[
        "ocsp",
        "-provider",
        "base",
        "-issuer",
        "ocsp/certs/ca.pem",
        "-serial",
        "16",
        "-req_text",
    ],
    &[
        "ocsp",
        "-provider",
        "base",
        "-respin",
        "ocsp/responses/deleg-nocerts.der",
        "-noverify",
        "-resp_text",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/ED25519.pem",
        "-noout",
        "-text",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/ED25519.pem",
        "-noout",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-noout",
    ],
    &["pkey", "-provider", "base", "-in", "keys/P-256.pem"],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-pubout",
    ],
    &["pkey", "-provider", "base", "-in", "keys/RSA.pem", "-noout"],
    &["pkey", "-provider", "base", "-in", "keys/RSA.pem"],
    &[
        "pkey",
        "-provider",
        "base",
        "-pubin",
        "-in",
        "keys/ED25519.pub",
        "-noout",
    ],
    &["pkey", "-provider", "base", "-pubin", "-in", "keys/RSA.pub"],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/ML-DSA-44.pem",
        "-noout",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/missing.pem",
        "-noout",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/RSA.enc.pem",
        "-passin",
        "pass:secret",
        "-noout",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-outform",
        "DER",
        "-out",
        "o.der",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-traditional",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-check",
        "-noout",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/X25519.pem",
        "-text",
        "-noout",
    ],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/X25519.pem",
        "-pubout",
    ],
    &["pkey", "-provider", "base", "-in", "keys/DH.pem", "-pubout"],
    &[
        "pkey",
        "-provider",
        "base",
        "-in",
        "keys/RSA-PSS.pem",
        "-pubout",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-sign",
        "-inkey",
        "keys/ED25519.pem",
        "-rawin",
        "-in",
        "keys/msg.txt",
        "-out",
        "s.bin",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-sign",
        "-inkey",
        "keys/RSA.pem",
        "-in",
        "keys/msg.sha256",
        "-out",
        "s.bin",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-sign",
        "-inkey",
        "keys/P-256.pem",
        "-in",
        "keys/P-256.digest",
        "-out",
        "s.bin",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-verify",
        "-pubin",
        "-inkey",
        "keys/P-256.pub",
        "-in",
        "keys/P-256.digest",
        "-sigfile",
        "keys/P-256.sig",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-verify",
        "-inkey",
        "keys/P-256.pem",
        "-in",
        "keys/P-256.digest",
        "-sigfile",
        "keys/P-256.sig",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-encrypt",
        "-pubin",
        "-inkey",
        "keys/RSA.pub",
        "-in",
        "keys/msg.txt",
        "-out",
        "c.bin",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-decrypt",
        "-inkey",
        "keys/RSA.pem",
        "-in",
        "keys/RSA.pkcs1.ct",
        "-out",
        "p.bin",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-derive",
        "-inkey",
        "keys/X25519.pem",
        "-peerkey",
        "keys/X25519-peer.pub",
        "-out",
        "d.bin",
    ],
    &[
        "pkeyutl",
        "-provider",
        "base",
        "-derive",
        "-inkey",
        "keys/P-256.pem",
        "-peerkey",
        "keys/P-256-peer.pub",
        "-out",
        "d.bin",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-verify",
        "-in",
        "cms/opaque.eml",
        "-CAfile",
        "cms/certs/ca.pem",
        "-out",
        "o.txt",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-verify",
        "-in",
        "cms/opaque.eml",
        "-noverify",
        "-out",
        "o.txt",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-verify",
        "-in",
        "cms/signed.eml",
        "-content",
        "cms/msg.txt",
        "-noverify",
        "-out",
        "o.txt",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-cmsout",
        "-print",
        "-noout",
        "-in",
        "cms/opaque.eml",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-cmsout",
        "-in",
        "cms/opaque.eml",
        "-out",
        "o.pem",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-sign",
        "-in",
        "cms/msg.txt",
        "-signer",
        "cms/certs/ED25519.pem",
        "-inkey",
        "cms/keys/ED25519.pem",
        "-out",
        "o.eml",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-decrypt",
        "-in",
        "cms/enc.eml",
        "-recip",
        "cms/certs/RSA.pem",
        "-inkey",
        "cms/keys/RSA.pem",
        "-out",
        "o.txt",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-encrypt",
        "-in",
        "cms/msg.txt",
        "-out",
        "o.eml",
        "cms/certs/RSA.pem",
    ],
    &[
        "cms",
        "-provider",
        "base",
        "-data_out",
        "-in",
        "cms/opaque.eml",
        "-out",
        "o.txt",
    ],
    &[
        "smime",
        "-provider",
        "base",
        "-verify",
        "-in",
        "cms/smime-signed.eml",
        "-noverify",
        "-out",
        "o.txt",
    ],
    &[
        "smime",
        "-provider",
        "base",
        "-verify",
        "-in",
        "cms/smime-signed.eml",
        "-CAfile",
        "cms/certs/ca.pem",
        "-out",
        "o.txt",
    ],
    &[
        "smime",
        "-provider",
        "base",
        "-pk7out",
        "-in",
        "cms/smime-signed.eml",
        "-out",
        "o.pem",
    ],
    &[
        "smime",
        "-provider",
        "base",
        "-sign",
        "-in",
        "cms/msg.txt",
        "-signer",
        "cms/certs/RSA.pem",
        "-inkey",
        "cms/keys/RSA.pem",
        "-out",
        "o.eml",
    ],
    &[
        "smime",
        "-provider",
        "base",
        "-encrypt",
        "-in",
        "cms/msg.txt",
        "-out",
        "o.eml",
        "cms/certs/RSA.pem",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-in",
        "x509/leaf.csr",
        "-noout",
        "-subject",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-in",
        "x509/leaf.csr",
        "-noout",
        "-verify",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-in",
        "x509/leaf.csr",
        "-noout",
        "-text",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-in",
        "x509/leaf.csr",
        "-noout",
        "-pubkey",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-in",
        "x509/leaf.csr",
        "-out",
        "o.pem",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-in",
        "x509/leaf.csr.der",
        "-inform",
        "DER",
        "-noout",
        "-subject",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-new",
        "-key",
        "keys/ED25519.pem",
        "-subj",
        "/CN=x",
        "-out",
        "o.pem",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-new",
        "-key",
        "keys/RSA.pem",
        "-subj",
        "/CN=x",
        "-out",
        "o.pem",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-x509",
        "-key",
        "keys/ED25519.pem",
        "-subj",
        "/CN=x",
        "-out",
        "o.pem",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-new",
        "-newkey",
        "ED25519",
        "-keyout",
        "k.pem",
        "-noenc",
        "-subj",
        "/CN=x",
        "-out",
        "o.pem",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-in",
        "x509/mldsa.csr",
        "-noout",
        "-subject",
    ],
    &[
        "req",
        "-provider",
        "base",
        "-new",
        "-key",
        "keys/P-256.pem",
        "-subj",
        "/CN=x",
        "-noout",
    ],
    &[
        "ec",
        "-in",
        "keys/P-256.pem",
        "-noout",
        "-text",
        "-provider",
        "base",
    ],
    &["ec", "-provider", "base", "-in", "keys/P-256.pem", "-noout"],
    &["ec", "-provider", "base", "-in", "keys/P-256.pem"],
    &[
        "ec",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-pubout",
    ],
    &[
        "ec",
        "-provider",
        "base",
        "-in",
        "keys/P-256.sec1.pem",
        "-noout",
    ],
    &[
        "ec",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pub",
        "-pubin",
        "-noout",
    ],
    &[
        "ec",
        "-provider",
        "base",
        "-in",
        "keys/ED25519.pem",
        "-noout",
    ],
    &[
        "ec",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-noout",
        "-check",
    ],
    &[
        "ec",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-param_out",
        "-noout",
    ],
    &[
        "ciphers",
        "-provider",
        "base",
        "-ciphersuites",
        "",
        "AES128-SHA",
    ],
    &[
        "crl",
        "-provider",
        "base",
        "-in",
        "verify/crl/int.crl.der",
        "-noout",
        "-text",
    ],
    &[
        "crl",
        "-provider",
        "base",
        "-in",
        "verify/crl/int.crl.der",
        "-noout",
        "-hash",
    ],
    &[
        "crl",
        "-provider",
        "base",
        "-in",
        "verify/crl/int.crl.der",
        "-noout",
        "-fingerprint",
    ],
    &[
        "crl",
        "-provider",
        "base",
        "-in",
        "verify/crl/int.crl.der",
        "-noout",
        "-CAfile",
        "verify/int.pem",
    ],
    &[
        "crl",
        "-provider",
        "base",
        "-in",
        "verify/crl/int.crl.der",
        "-noout",
        "-issuer",
        "-hash",
    ],
    &[
        "crl",
        "-provider",
        "base",
        "-in",
        "verify/crl/int.crl.der",
        "-noout",
        "-issuer",
        "-fingerprint",
    ],
    &[
        "crl",
        "-provider",
        "base",
        "-in",
        "verify/crl/int.crl.der",
        "-noout",
        "-hash_old",
    ],
    &[
        "crl",
        "-provider",
        "base",
        "-in",
        "verify/crl/int.crl.der",
        "-hash",
        "-out",
        "o.pem",
    ],
    &[
        "crl2pkcs7",
        "-provider",
        "base",
        "-nocrl",
        "-certfile",
        "verify/root.pem",
    ],
    &["dgst", "-provider", "base", "-sha256", "keys/msg.txt"],
    &[
        "dgst",
        "-provider",
        "base",
        "-sign",
        "keys/RSA.pem",
        "-sha256",
        "-out",
        "s.bin",
        "keys/msg.txt",
    ],
    &[
        "dgst",
        "-provider",
        "base",
        "-sign",
        "keys/ED25519.pem",
        "-out",
        "s.bin",
        "keys/msg.txt",
    ],
    &["dgst", "-provider", "base", "-hmac", "k", "keys/msg.txt"],
    &[
        "dhparam",
        "-provider",
        "base",
        "-in",
        "keys/DH.params.pem",
        "-noout",
        "-text",
    ],
    &[
        "dhparam",
        "-provider",
        "base",
        "-in",
        "keys/DH.params.pem",
        "-check",
        "-noout",
    ],
    &["dhparam", "-provider", "base", "512"],
    &["dhparam", "-provider", "base", "-dsaparam", "512"],
    &[
        "dhparam",
        "-provider",
        "base",
        "-in",
        "keys/DH.params.pem",
        "-dsaparam",
        "-noout",
    ],
    &[
        "ecparam",
        "-provider",
        "base",
        "-name",
        "P-256",
        "-text",
        "-noout",
    ],
    &[
        "ecparam",
        "-provider",
        "base",
        "-in",
        "keys/P-256.ecparams.pem",
        "-noout",
    ],
    &[
        "ecparam",
        "-provider",
        "base",
        "-name",
        "P-256",
        "-genkey",
        "-noout",
    ],
    &[
        "enc",
        "-aes-128-cbc",
        "-provider",
        "base",
        "-K",
        "000102030405060708090a0b0c0d0e0f",
        "-iv",
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "-in",
        "enc/text.txt",
    ],
    &["genpkey", "-provider", "base", "-algorithm", "ED25519"],
    &[
        "genpkey",
        "-provider",
        "base",
        "-algorithm",
        "ML-DSA-44",
        "-pkeyopt",
        "hexseed:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ],
    &["genrsa", "-out", "/dev/null", "-provider", "base", "512"],
    &["genrsa", "-provider", "base", "-out", "k.pem", "512"],
    &[
        "kdf",
        "-provider",
        "base",
        "-keylen",
        "16",
        "-kdfopt",
        "digest:SHA256",
        "-kdfopt",
        "key:k",
        "HKDF",
    ],
    &[
        "mac",
        "-provider",
        "base",
        "-digest",
        "SHA256",
        "-macopt",
        "key:k",
        "HMAC",
    ],
    &["passwd", "-provider", "base", "-salt", "ab", "pw"],
    &["passwd", "-provider", "base", "-6", "-salt", "ab", "pw"],
    &[
        "pkcs12",
        "-provider",
        "base",
        "-in",
        "pkcs12/files/P-256.p12",
        "-passin",
        "pass:oxi-ssl fixture passphrase",
        "-noout",
    ],
    &[
        "pkcs12",
        "-provider",
        "base",
        "-in",
        "pkcs12/files/P-256.p12",
        "-passin",
        "pass:oxi-ssl fixture passphrase",
        "-nokeys",
        "-nomacver",
    ],
    &[
        "pkcs12",
        "-provider",
        "base",
        "-export",
        "-in",
        "pkcs12/keys/P-256/cert.pem",
        "-inkey",
        "pkcs12/keys/P-256/key.pem",
        "-nomac",
        "-keypbe",
        "NONE",
        "-certpbe",
        "NONE",
        "-passout",
        "pass:",
        "-out",
        "out.p12",
    ],
    &[
        "pkcs7",
        "-provider",
        "base",
        "-in",
        "cms/pkcs7/certs3.pem",
        "-print_certs",
        "-noout",
    ],
    &[
        "pkcs7",
        "-provider",
        "base",
        "-in",
        "cms/pkcs7/certs3.pem",
        "-print_certs",
        "-text",
        "-noout",
    ],
    &[
        "pkcs8",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-nocrypt",
    ],
    &[
        "pkcs8",
        "-provider",
        "base",
        "-in",
        "keys/ED25519.pem",
        "-nocrypt",
    ],
    &[
        "pkcs8",
        "-provider",
        "base",
        "-in",
        "keys/ED25519.enc.pem",
        "-passin",
        "pass:secret",
    ],
    &[
        "pkcs8",
        "-provider",
        "base",
        "-in",
        "keys/P-256.pem",
        "-topk8",
        "-passout",
        "pass:x",
        "-out",
        "o.pem",
    ],
    &[
        "pkcs8",
        "-provider",
        "base",
        "-in",
        "keys/P-256.sec1.pem",
        "-topk8",
        "-nocrypt",
    ],
    &[
        "pkcs8",
        "-provider",
        "base",
        "-in",
        "keys/RSA.enc.pem",
        "-passin",
        "pass:secret",
        "-topk8",
        "-nocrypt",
    ],
    &[
        "pkcs8",
        "-provider",
        "base",
        "-in",
        "keys/X25519.pem",
        "-nocrypt",
    ],
    &[
        "pkcs8",
        "-provider",
        "base",
        "-in",
        "keys/ML-DSA-44.pem",
        "-nocrypt",
    ],
    &[
        "pkeyparam",
        "-provider",
        "base",
        "-in",
        "keys/P-256.ecparams.pem",
        "-noout",
        "-text",
    ],
    &[
        "pkeyparam",
        "-provider",
        "base",
        "-in",
        "keys/DH.params.pem",
        "-noout",
    ],
    &["prime", "-provider", "base", "11"],
    &["prime", "-provider", "base", "-generate", "-bits", "16"],
    &[
        "prime",
        "-provider",
        "base",
        "-generate",
        "-bits",
        "16",
        "-safe",
    ],
    &["rand", "-provider", "base", "-hex", "4"],
    &["rehash", "-provider", "base", "-v", "verify/capath"],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.pem",
        "-noout",
        "-modulus",
    ],
    &["rsa", "-provider", "base", "-in", "keys/RSA.pem"],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.pem",
        "-noout",
        "-check",
    ],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.trad.pem",
        "-noout",
    ],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.pub",
        "-pubin",
        "-noout",
    ],
    &["rsa", "-provider", "base", "-in", "keys/RSA.pem", "-pubout"],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.enc.pem",
        "-passin",
        "pass:secret",
        "-noout",
    ],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.pem",
        "-outform",
        "DER",
        "-out",
        "o.der",
    ],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.pem",
        "-outform",
        "PVK",
        "-out",
        "o.b",
    ],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.pem",
        "-RSAPublicKey_out",
    ],
    &[
        "rsa",
        "-provider",
        "base",
        "-in",
        "keys/RSA.pem",
        "-check",
        "-noout",
        "-modulus",
    ],
    &["s_client", "-provider", "base", "-connect", "127.0.0.1:9"],
    &[
        "s_server",
        "-provider",
        "base",
        "-accept",
        "0",
        "-cert",
        "verify/leaf.pem",
        "-key",
        "keys/ED25519.pem",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-subject",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-text",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-fingerprint",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-hash",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-pubkey",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-key",
        "keys/ED25519.pem",
        "-out",
        "o.pem",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-new",
        "-key",
        "keys/RSA.pem",
        "-subj",
        "/CN=x",
        "-out",
        "o.pem",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-req",
        "-in",
        "x509/leaf.csr",
        "-key",
        "keys/ED25519.pem",
        "-out",
        "o.pem",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "x509/rsa.pem",
        "-noout",
        "-text",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "x509/p256.pem",
        "-noout",
        "-pubkey",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-ext",
        "subjectAltName",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-purpose",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-checkhost",
        "leaf.example",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-key",
        "keys/RSA.pem",
        "-out",
        "o.pem",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-req",
        "-in",
        "x509/leaf.csr",
        "-key",
        "keys/RSA.pem",
        "-out",
        "o.pem",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-x509toreq",
        "-key",
        "keys/RSA.pem",
        "-out",
        "o.pem",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-subject_hash_old",
        "-issuer_hash",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "x509/rsa.pem",
        "-noout",
        "-modulus",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-subject",
        "-pubkey",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-fingerprint",
        "-sha256",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-checkend",
        "0",
    ],
    &[
        "x509",
        "-provider",
        "base",
        "-in",
        "verify/leaf.pem",
        "-noout",
        "-ocspid",
    ],
];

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
            .status_within(BUILD_DEADLINE)
            .unwrap_or_else(|err| panic!("cargo build: {err}"));
        assert!(status.success(), "cargo build -p oxi-ssl-cli failed");
        let binary = dir.join(format!("oxi-ssl{}", std::env::consts::EXE_SUFFIX));
        assert!(binary.is_file(), "{} was not built", binary.display());
        binary
    })
}

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rust")
        .join("app-cases")
}

/// What one run printed and wrote.
#[derive(Debug, PartialEq, Eq)]
struct Printed {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    files: BTreeMap<String, Vec<u8>>,
}

/// `bytes` without the oracle's error-stack lines (`<hex>:error:`), which
/// carry thread ids and its source paths; a line whose stack starts after
/// a message keeps the message.
fn without_stack(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        let start = line
            .windows(7)
            .position(|window| window == b":error:")
            .map(|end| {
                let start = line[..end]
                    .iter()
                    .rposition(|byte| !byte.is_ascii_hexdigit())
                    .map_or(0, |last| last + 1);
                (end - start >= 8).then_some(start)
            });
        match start.flatten() {
            Some(0) => {}
            Some(start) => {
                out.extend_from_slice(&line[..start]);
                out.push(b'\n');
            }
            None => out.extend_from_slice(line),
        }
    }
    out
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap_or_else(|err| panic!("{}: {err}", to.display()));
    for entry in fs::read_dir(from).unwrap_or_else(|err| panic!("{}: {err}", from.display())) {
        let entry = entry.unwrap_or_else(|err| panic!("{}: {err}", from.display()));
        let path = entry.path();
        let target = to.join(entry.file_name());
        if path.is_dir() {
            copy_tree(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        }
    }
}

static SERIAL_DIR: AtomicUsize = AtomicUsize::new(0);

/// Runs `row` through `binary` in a fresh folder holding the fixture
/// folders the row names.
fn run(binary: &Path, row: &[&str]) -> Printed {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli_base_provider")
        .join(SERIAL_DIR.fetch_add(1, Ordering::Relaxed).to_string());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    fs::write(dir.join(NO_CONFIG), b"").unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let files = corpus().join("files");
    for entry in fs::read_dir(&files).unwrap_or_else(|err| panic!("{}: {err}", files.display())) {
        let entry = entry.unwrap_or_else(|err| panic!("{}: {err}", files.display()));
        let folder = entry.file_name().to_string_lossy().into_owned();
        if row.iter().any(|arg| arg.starts_with(&format!("{folder}/"))) {
            copy_tree(&entry.path(), &dir.join(&folder));
        }
    }
    let before: Vec<_> = fs::read_dir(&dir)
        .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
        .unwrap_or_default();
    let output = Command::new(binary)
        .args(row)
        .current_dir(&dir)
        .env("OPENSSL_CONF", NO_CONFIG)
        .stdin(Stdio::null())
        .output_within(RUN_DEADLINE)
        .unwrap_or_else(|err| panic!("{}: {err}", binary.display()));
    let mut written = BTreeMap::new();
    for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
        if !before.contains(&entry.file_name()) && entry.path().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            written.insert(name, fs::read(entry.path()).unwrap_or_default());
        }
    }
    let _ = fs::remove_dir_all(&dir);
    Printed {
        status: output.status.code(),
        stdout: without_stack(&output.stdout),
        stderr: without_stack(&output.stderr),
        files: written,
    }
}

fn show(printed: &Printed) -> String {
    format!(
        "{:?} | out: {} | err: {} | files: {:?}",
        printed.status,
        String::from_utf8_lossy(&printed.stdout).replace('\n', "|"),
        String::from_utf8_lossy(&printed.stderr).replace('\n', "|"),
        printed.files.keys().collect::<Vec<_>>()
    )
}

fn release(oracle: &Oracle) -> String {
    let (major, minor, patch) = oracle.release;
    format!("{major}.{minor}.{patch}")
}

#[test]
fn every_command_fails_under_the_base_provider_alone_where_the_oracle_does() {
    let targets: Vec<Oracle> = oracles()
        .into_iter()
        .filter(|oracle| {
            let target = oracle.at_least(4, 1);
            if !target {
                println!(
                    "SKIP base provider rows against {}: the parity target is 4.1 (ADR 0005)",
                    release(oracle)
                );
            }
            target
        })
        .collect();
    if targets.is_empty() {
        eprintln!("SKIP base provider rows: no 4.1 oracle (set OXI_SSL_ORACLES)");
        return;
    }
    let binary = oxi_ssl();
    let next = AtomicUsize::new(0);
    let failures = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                while let Some(row) = ROWS.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let ours = run(binary, row);
                    for oracle in &targets {
                        let theirs = run(&oracle.path, row);
                        if ours != theirs {
                            failures.lock().expect("lock").push(format!(
                                "{}\n  oxi-ssl {}\n  {} {}",
                                row.join(" "),
                                show(&ours),
                                release(oracle),
                                show(&theirs)
                            ));
                        }
                    }
                }
            });
        }
    });
    let failures = failures.into_inner().expect("lock");
    println!(
        "base provider: {} rows against {} oracles, {} differ",
        ROWS.len(),
        targets.len(),
        failures.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_row_loads_the_base_provider_alone() {
    let stray: Vec<String> = ROWS
        .iter()
        .filter(|row| {
            let named: Vec<&str> = row
                .windows(2)
                .filter(|pair| pair[0] == "-provider")
                .map(|pair| pair[1])
                .collect();
            named.is_empty() || named.iter().any(|name| *name != "base")
        })
        .map(|row| row.join(" "))
        .collect();
    assert!(stray.is_empty(), "{stray:?}");
}

/// The lines `oxi-ssl` prints for `args`.
fn listed(args: &[&str]) -> Vec<String> {
    let output = Command::new(oxi_ssl())
        .args(args)
        .output_in_time()
        .unwrap_or_else(|err| panic!("oxi-ssl {args:?}: {err}"));
    assert!(output.status.success(), "oxi-ssl {args:?} failed");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn every_command_that_takes_a_provider_has_a_row() {
    let commands = listed(&["list", "-1", "-commands"]);
    assert!(
        commands.iter().any(|command| command == "verify"),
        "{commands:?}"
    );
    let missing: Vec<&String> = commands
        .iter()
        .filter(|command| {
            listed(&["list", "-options", command.as_str()])
                .iter()
                .any(|option| option == "provider s")
        })
        .filter(|command| !UNCHECKED.iter().any(|(name, _)| *name == command.as_str()))
        .filter(|command| !ROWS.iter().any(|row| row[0] == command.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "commands that take -provider with no row under the base provider alone: {missing:?}"
    );
}
