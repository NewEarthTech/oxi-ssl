//! `pkcs7`: read a PKCS #7 message and write it again, or print the
//! certificates and CRLs it carries (openssl-pkcs7(1)).
//!
//! The message is read from PEM (the `PKCS7` label) or DER and written as
//! DER, whatever encoding it came in. `-print_certs` prints each
//! certificate's `subject=` and `issuer=` lines (not with `-quiet`), its
//! text with `-text`, and its PEM (not with `-noout`), then a blank line;
//! then each CRL's text and PEM. `-print` prints every field of the
//! message in PKCS #7's template first, and does not stop the message being
//! written.

use oxi_ssl::cms::{Content, ContentInfo, PKCS7_PEM_LABEL};
use oxi_ssl::x509::name::NameFlags;
use oxi_ssl::x509::{CertificateRevocationList, NameContext};

use super::usage_error;
use crate::Io;
use crate::certtext::{self, DateFormat, TextOptions};
use crate::commands::strerror;
use crate::keys::file::{Access, create_output, read_capped, read_file_or_empty};
use crate::opts::{self, Entry, FileFormat, Spec, Value};

const SPEC: Spec = Spec {
    command: "pkcs7",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file"),
        Entry::opt("inform", Value::PemDer, "Input format - DER or PEM"),
        Entry::Section("Output options"),
        Entry::opt("outform", Value::PemDer, "Output format - DER or PEM"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::flag("noout", "Don't output encoded data"),
        Entry::flag("text", "Print full details of certificates"),
        Entry::flag("print", "Print out all fields of the PKCS7 structure"),
        Entry::flag(
            "print_certs",
            "Print_certs  print any certs or crl in the input",
        ),
        Entry::flag(
            "quiet",
            "When used with -print_certs, it produces a cleaner output",
        ),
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

/// Runs `pkcs7`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => return usage_error(SPEC.command, &SPEC, &error, io),
    };
    if let Some(extra) = parsed.params.first() {
        let error = opts::ParseError::Extra(extra.to_vec());
        return usage_error(SPEC.command, &SPEC, &error, io);
    }
    let der_in = parsed
        .value("inform")
        .is_some_and(|value| FileFormat::parse(value) == Ok(FileFormat::Der));
    let der_out = parsed
        .value("outform")
        .is_some_and(|value| FileFormat::parse(value) == Ok(FileFormat::Der));
    let Some(bytes) = read_input(parsed.value("in"), io) else {
        return 1;
    };
    let message = if der_in {
        super::cms::message(&bytes)
    } else {
        oxi_ssl::pem::decode_all(&bytes)
            .ok()
            .and_then(|blocks| {
                blocks
                    .into_iter()
                    .find(|block| block.label() == PKCS7_PEM_LABEL)
            })
            .and_then(|block| super::cms::message(block.contents()))
    };
    let Some(message) = message else {
        say!(io.stderr, "unable to load PKCS7 object");
        return 1;
    };
    let mut output = match create_output(parsed.value("out"), Access::Public, None, io) {
        Ok(output) => output,
        Err(_) => return 1,
    };
    let noout = parsed.flag("noout");
    let mut printed = Vec::new();
    if parsed.flag("print") {
        let Ok(text) = message.print_pkcs7() else {
            say!(io.stderr, "unable to write pkcs7 object");
            return 1;
        };
        printed = text;
    }
    let out = if parsed.flag("print_certs") {
        print_certs(&message, parsed.flag("text"), parsed.flag("quiet"), noout)
    } else if noout {
        Vec::new()
    } else {
        let Ok(der) = message.to_der() else {
            say!(io.stderr, "unable to write pkcs7 object");
            return 1;
        };
        if der_out {
            der
        } else {
            oxi_ssl::pem::encode(PKCS7_PEM_LABEL, &der)
                .as_bytes()
                .to_vec()
        }
    };
    printed.extend_from_slice(&out);
    match output.write_all(&printed, io.stdout) {
        Ok(()) => 0,
        Err(error) => output.failed("pkcs7", &error, io.stderr),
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

/// What `-print_certs` writes.
fn print_certs(message: &ContentInfo, text: bool, quiet: bool, noout: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let Content::SignedData(signed) = message.content() else {
        return out;
    };
    let options = TextOptions {
        names: NameFlags::DEFAULT,
        dates: DateFormat::default(),
        certopt: certtext::CertOpt::default(),
        aux: None,
    };
    for certificate in signed.certificates() {
        // The text holds the names, so -text prints no name lines.
        if !quiet && !text {
            out.extend_from_slice(b"subject=");
            out.extend(
                certificate
                    .subject()
                    .print(NameFlags::DEFAULT, NameContext::Field),
            );
            out.extend_from_slice(b"\nissuer=");
            out.extend(
                certificate
                    .issuer()
                    .print(NameFlags::DEFAULT, NameContext::Field),
            );
            out.push(b'\n');
        }
        if text {
            out.extend(certtext::certificate(certificate, &options));
        }
        if !noout {
            out.extend_from_slice(certificate.to_pem().as_bytes());
        }
        out.push(b'\n');
    }
    for crl in signed.crls() {
        out.extend(crl_text(crl));
        if !noout {
            out.extend_from_slice(crl.to_pem().as_bytes());
        }
        out.push(b'\n');
    }
    out
}

/// A CRL as `openssl crl -text` prints it.
pub fn crl_text(crl: &CertificateRevocationList) -> Vec<u8> {
    let mut out = Vec::new();
    let push = |out: &mut Vec<u8>, text: &str| out.extend_from_slice(text.as_bytes());
    push(&mut out, "Certificate Revocation List (CRL):\n");
    let version = match crl.version() {
        oxi_ssl::x509::CrlVersion::V1 => 0,
        _ => 1,
    };
    push(
        &mut out,
        &format!("    Version {} (0x{version:x})\n", version + 1),
    );
    let algorithm = crl.tbs_signature();
    push(
        &mut out,
        &format!(
            "    Signature Algorithm: {}\n",
            certtext::signature_name(algorithm)
        ),
    );
    certtext::pss_lines(&mut out, algorithm, 8);
    push(&mut out, "    Issuer: ");
    out.extend(crl.issuer().print(NameFlags::DEFAULT, NameContext::Field));
    out.push(b'\n');
    push(
        &mut out,
        &format!(
            "    Last Update: {}\n",
            certtext::time_text(crl.this_update(), DateFormat::default())
        ),
    );
    match crl.next_update() {
        Some(time) => push(
            &mut out,
            &format!(
                "    Next Update: {}\n",
                certtext::time_text(time, DateFormat::default())
            ),
        ),
        None => push(&mut out, "    Next Update: NONE\n"),
    }
    if !crl.extensions().is_empty() {
        push(&mut out, "    CRL extensions:\n");
        for extension in crl.extensions() {
            crl_extension(&mut out, extension, 8);
        }
    }
    if crl.revoked_count() == 0 {
        push(&mut out, "No Revoked Certificates.\n");
    } else {
        push(&mut out, "Revoked Certificates:\n");
        for entry in crl.revoked() {
            push(&mut out, "    Serial Number: ");
            out.extend(upper_hex(entry.serial_number().as_bytes()));
            out.push(b'\n');
            push(
                &mut out,
                &format!(
                    "        Revocation Date: {}\n",
                    certtext::time_text(entry.revocation_date(), DateFormat::default())
                ),
            );
            if !entry.extensions().is_empty() {
                push(&mut out, "        CRL entry extensions:\n");
                for extension in entry.extensions() {
                    crl_extension(&mut out, extension, 12);
                }
            }
        }
    }
    let algorithm = crl.signature_algorithm();
    push(
        &mut out,
        &format!(
            "    Signature Algorithm: {}\n    Signature Value:\n",
            certtext::signature_name(algorithm)
        ),
    );
    certtext::pss_lines(&mut out, algorithm, 8);
    certtext::dump(&mut out, crl.signature_value(), 8, 24);
    out
}

/// The reason codes of RFC 5280 section 5.3.1 as `crl -text` names them.
const REASONS: [&str; 11] = [
    "Unspecified",
    "Key Compromise",
    "CA Compromise",
    "Affiliation Changed",
    "Superseded",
    "Cessation Of Operation",
    "Certificate Hold",
    "",
    "Remove From CRL",
    "Privilege Withdrawn",
    "AA Compromise",
];

/// One CRL or CRL entry extension at `width`: the number, reason and date
/// ones as `crl -text` prints them, the rest as `x509 -text` does.
fn crl_extension(out: &mut Vec<u8>, extension: &oxi_ssl::x509::Extension, width: usize) {
    let dotted = extension.oid().to_string();
    let element = oxi_ssl::asn1::Reader::new(extension.value())
        .read_element()
        .ok()
        .map(|element| element.contents().to_vec());
    let text = match (dotted.as_str(), element) {
        ("2.5.29.20" | "2.5.29.27", Some(number)) if number.len() <= 8 => {
            Some(certtext::integer_decimal(&number))
        }
        ("2.5.29.20" | "2.5.29.27", Some(number)) => Some(format!(
            "0x{}",
            String::from_utf8_lossy(&upper_hex(&number))
        )),
        ("2.5.29.21", Some(code)) => match code.as_slice() {
            [code] => REASONS
                .get(usize::from(*code))
                .filter(|name| !name.is_empty())
                .map(|name| (*name).to_string()),
            _ => None,
        },
        ("2.5.29.24", Some(_)) => oxi_ssl::asn1::Reader::new(extension.value())
            .read::<oxi_ssl::asn1::GeneralizedTime>()
            .ok()
            .map(|time| certtext::date(&time.date_time(), DateFormat::default())),
        _ => None,
    };
    let Some(text) = text else {
        certtext::extension(out, extension, width, certtext::Unknown::Text);
        return;
    };
    out.resize(out.len() + width, b' ');
    out.extend_from_slice(certtext::long_name(extension.oid()).as_bytes());
    out.extend_from_slice(if extension.critical() {
        b": critical\n"
    } else {
        b": \n"
    });
    out.resize(out.len() + width + 4, b' ');
    out.extend_from_slice(text.as_bytes());
    out.push(b'\n');
}

/// An INTEGER's octets as upper-case hex, as `crl -text` prints a serial.
fn upper_hex(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .flat_map(|byte| format!("{byte:02X}").into_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;
    use crate::keys::file::flood::{self, TAKEN};

    fn fixture(path: &str) -> Vec<u8> {
        std::fs::read(format!("../../rust/app-cases/files/{path}")).expect("fixture")
    }

    /// `pkcs7` and `crl2pkcs7`: a PKCS #7, CRL or certificate file past 16
    /// MiB holds nothing, where the oracle reads a long file to its end,
    /// finding what this one starts with, and gives up at the first bytes
    /// of `/dev/zero`; stdin past the bound holds nothing too, and each
    /// read stops at the bound.
    #[test]
    fn long_inputs_hold_nothing() {
        let p7 = flood::oversized("pkcs7-p7", &fixture("cms/pkcs7/certs3.pem"));
        let crl = flood::oversized("pkcs7-crl", &fixture("verify/crl/root-and-crl.pem"));
        let certs = flood::oversized("pkcs7-certs", &fixture("verify/root.pem"));
        let empty = certs.with_file_name("empty");
        std::fs::write(&empty, b"").expect("written");
        let [p7, crl, certs, empty] =
            [&p7, &crl, &certs, &empty].map(|path| path.to_string_lossy().into_owned());
        let no_certificates = run(&["crl2pkcs7", "-nocrl", "-certfile", &empty], b"");
        let mut names = vec![(p7.clone(), crl.clone(), certs.clone())];
        if cfg!(unix) {
            names.push(("/dev/zero".into(), "/dev/zero".into(), "/dev/zero".into()));
        }
        let ran: Vec<_> = names
            .iter()
            .map(|(p7, crl, certs)| {
                (
                    run(&["pkcs7", "-in", p7], b""),
                    run(&["crl2pkcs7", "-in", crl], b""),
                    run(&["crl2pkcs7", "-nocrl", "-certfile", certs], b""),
                )
            })
            .collect();
        let floods = [
            (flood::run(&["pkcs7"]), "unable to load PKCS7 object\n"),
            (flood::run(&["crl2pkcs7"]), "unable to load CRL\n"),
        ];
        flood::remove(std::path::Path::new(&p7));
        flood::remove(std::path::Path::new(&crl));
        flood::remove(std::path::Path::new(&certs));
        assert_eq!(no_certificates.0, 0, "{}", no_certificates.2);
        for (pkcs7, crl2pkcs7, certfile) in ran {
            let unloaded = |line: &str| (1, String::new(), format!("unable to load {line}\n"));
            assert_eq!(pkcs7, unloaded("PKCS7 object"));
            assert_eq!(crl2pkcs7, unloaded("CRL"));
            assert_eq!(certfile, no_certificates);
        }
        for ((code, out, err, taken), want) in floods {
            assert_eq!((code, out.as_str(), err.as_str()), (1, "", want));
            assert!(taken <= TAKEN, "{taken} bytes of stdin taken");
        }
    }
}
