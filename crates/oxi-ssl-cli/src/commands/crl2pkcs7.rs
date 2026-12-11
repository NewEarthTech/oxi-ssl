//! `crl2pkcs7`: a certs-only PKCS #7 message from a CRL and certificate
//! files (openssl-crl2pkcs7(1)).
//!
//! The CRL comes from `-in` or stdin, PEM or DER, unless `-nocrl`. Each
//! `-certfile` adds the certificates of a PEM file, in the order they come;
//! a file that holds none adds none, but makes the message carry a
//! certificates field, empty if need be, as the oracle writes it. A
//! certificate block that does not decode fails the command, as it fails
//! the oracle's. The
//! message is a SignedData with no content and no signer (RFC 5652
//! section 5.2), written as PEM or DER.

use oxi_ssl::asn1::{ObjectIdentifier, Tag, Writer};
use oxi_ssl::cms::PKCS7_PEM_LABEL;
use oxi_ssl::x509::{Certificate, CertificateRevocationList};

use super::params::Providers;
use super::usage_error;
use crate::Io;
use crate::commands::strerror;
use crate::keys::file::{Access, create_output, read_capped, read_file_or_empty};
use crate::opts::{self, Entry, FileFormat, ParseError, Spec, Value};

pub(super) const SPEC: Spec = Spec {
    command: "crl2pkcs7",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file"),
        Entry::opt("inform", Value::PemDer, "Input format - DER or PEM"),
        Entry::flag("nocrl", "No crl to load, just certs from '-certfile'"),
        Entry::opt(
            "certfile",
            Value::InFile,
            "File of chain of certs to a trusted CA; can be repeated",
        ),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::opt("outform", Value::PemDer, "Output format - DER or PEM"),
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
    ],
};

/// Runs `crl2pkcs7`. The provider options are read as ADR 0012 places them
/// ([`Providers::take_all`]), and change nothing here.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    if let Err(code) = Providers::default().take_all(&SPEC, args, io) {
        return code;
    }
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => return usage_error(SPEC.command, &SPEC, &error, io),
    };
    if let Some(extra) = parsed.params.first() {
        return usage_error(SPEC.command, &SPEC, &ParseError::Extra(extra.to_vec()), io);
    }
    let der_in = parsed
        .value("inform")
        .is_some_and(|value| FileFormat::parse(value) == Ok(FileFormat::Der));
    let der_out = parsed
        .value("outform")
        .is_some_and(|value| FileFormat::parse(value) == Ok(FileFormat::Der));
    let mut crls = Vec::new();
    if !parsed.flag("nocrl") {
        let Some(bytes) = read_input(parsed.value("in"), io) else {
            return 1;
        };
        let crl = if der_in {
            CertificateRevocationList::from_der(&bytes).ok()
        } else {
            CertificateRevocationList::from_pem(&bytes).ok()
        };
        let Some(crl) = crl else {
            say!(io.stderr, "unable to load CRL");
            return 1;
        };
        crls.push(crl);
    }
    let mut certificates: Option<Vec<Certificate>> = None;
    for (name, value) in &parsed.opts {
        if *name != "certfile" {
            continue;
        }
        let file = value.unwrap_or_default();
        // A folder, and a file past 16 MiB, hold no certificate.
        let Ok(bytes) = read_file_or_empty(&opts::path(file)) else {
            say!(io.stderr, "error opening the file, ", file);
            say!(io.stderr, "error loading certificates");
            return 1;
        };
        // A certificate block that does not decode fails the file, as the
        // oracle's does; text without one gives no certificates.
        let Ok(found) = Certificate::from_pem_all(&bytes) else {
            say!(io.stderr, "error reading the file, ", file);
            say!(io.stderr, "error loading certificates");
            return 1;
        };
        certificates.get_or_insert_default().extend(found);
    }
    let der = certs_only(certificates.as_deref(), &crls);
    let out = if der_out {
        der
    } else {
        oxi_ssl::pem::encode(PKCS7_PEM_LABEL, &der)
            .as_bytes()
            .to_vec()
    };
    let mut output = match create_output(parsed.value("out"), Access::Public, None, io) {
        Ok(output) => output,
        Err(_) => return 1,
    };
    match output.write_all(&out, io.stdout) {
        Ok(()) => 0,
        Err(error) => output.failed("crl2pkcs7", &error, io.stderr),
    }
}

/// The bytes of `-in`, or stdin. A folder, and input past 16 MiB, hold
/// nothing ([`read_file_or_empty`]).
fn read_input(path: Option<&[u8]>, io: &mut Io<'_>) -> Option<Vec<u8>> {
    match path {
        None | Some(b"-") => Some(read_capped(&mut io.stdin, 0).unwrap_or_default()),
        Some(name) => match read_file_or_empty(&opts::path(name)) {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                say!(
                    io.stderr,
                    "Can't open \"",
                    name,
                    "\" for reading, ",
                    strerror(&error)
                );
                None
            }
        },
    }
}

/// The certs-only SignedData: version 1, no digest algorithms, `data`
/// with no content, the certificates in the order given when a
/// `-certfile` was named, the CRLs when there are any, and no signer.
fn certs_only(certificates: Option<&[Certificate]>, crls: &[CertificateRevocationList]) -> Vec<u8> {
    const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.2");
    const DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.1");
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.write(&SIGNED_DATA);
        w.explicit(0, |w| {
            w.sequence(|w| {
                w.write(&1u64);
                w.element(Tag::SET, &[]);
                w.sequence(|w| w.write(&DATA));
                if let Some(certificates) = certificates {
                    let body: Vec<u8> = certificates
                        .iter()
                        .flat_map(|certificate| certificate.to_der().to_vec())
                        .collect();
                    w.element(Tag::context_constructed(0), &body);
                }
                if !crls.is_empty() {
                    let body: Vec<u8> = crls.iter().flat_map(|crl| crl.to_der().to_vec()).collect();
                    w.element(Tag::context_constructed(1), &body);
                }
                w.element(Tag::SET, &[]);
            });
        });
    });
    writer.into_vec()
}
