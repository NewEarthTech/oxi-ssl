//! Tokens the mutators splice in, built from the registries the parsers
//! read: the key algorithms', curves', extensions', and request
//! attributes' object identifiers, the PEM labels of RFC 7468, and the
//! CLI's option names.

use oxi_ssl_asn1::ObjectIdentifier;
use oxi_ssl_asn1::Writer;
use oxi_ssl_cli::Io;
use oxi_ssl_hash::Algorithm;
use oxi_ssl_pkcs::KeyAlgorithm;
use oxi_ssl_pkey::ec::Curve;
use oxi_ssl_x509::{
    AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, CertificateIssuer,
    CertificatePolicies, CrlDistributionPoints, CrlNumber, CrlReason, DeltaCrlIndicator,
    ExtendedKeyUsage, ExtensionValue, FreshestCrl, InhibitAnyPolicy, InvalidityDate, IssuerAltName,
    IssuingDistributionPoint, KeyUsage, NameConstraints, PolicyConstraints, PolicyMappings,
    RequestAttribute, SubjectAltName, SubjectKeyIdentifier,
};

use crate::mutate::Format;

/// The labels RFC 7468 registers, with the legacy ones OpenSSL writes.
const PEM_LABELS: [&str; 14] = [
    "CERTIFICATE",
    "X509 CRL",
    "CERTIFICATE REQUEST",
    "PKCS7",
    "CMS",
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "ATTRIBUTE CERTIFICATE",
    "PUBLIC KEY",
    "TRUSTED CERTIFICATE",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "EC PARAMETERS",
    "",
];

/// DER fragments that sit on the reader's decisions: lengths at each
/// change of form, the shortest elements, and the reserved tag.
const DER_FRAGMENTS: [&[u8]; 16] = [
    &[0x80],
    &[0x81, 0x80],
    &[0x82, 0x01, 0x00],
    &[0x84, 0xff, 0xff, 0xff, 0xff],
    &[0x05, 0x00],
    &[0x02, 0x01, 0x00],
    &[0x02, 0x01, 0x01],
    &[0x02, 0x02, 0x00, 0x80],
    &[0x01, 0x01, 0xff],
    &[0x03, 0x01, 0x00],
    &[0x04, 0x00],
    &[0x30, 0x00],
    &[0xa0, 0x00],
    &[0x81, 0x00],
    &[0x00, 0x00],
    &[0x1f, 0x81, 0x00],
];

/// The commands whose `-help` names the options the CLI reads. None of
/// them touches a file.
const HELP_COMMANDS: [&str; 6] = ["dgst", "rand", "list", "version", "help", "verify"];

/// The identifiers of every extension oxi-ssl reads, CRL and entry ones
/// included, the request attributes PKCS #9 types, and DH's and DHX's
/// key algorithms, which [`KeyAlgorithm::all`] leaves out.
fn more_oids() -> [ObjectIdentifier; 26] {
    [
        BasicConstraints::OID,
        KeyUsage::OID,
        ExtendedKeyUsage::OID,
        SubjectAltName::OID,
        IssuerAltName::OID,
        SubjectKeyIdentifier::OID,
        AuthorityKeyIdentifier::OID,
        NameConstraints::OID,
        CertificatePolicies::OID,
        PolicyMappings::OID,
        PolicyConstraints::OID,
        InhibitAnyPolicy::OID,
        AuthorityInfoAccess::OID,
        CrlDistributionPoints::OID,
        CrlNumber::OID,
        DeltaCrlIndicator::OID,
        IssuingDistributionPoint::OID,
        FreshestCrl::OID,
        CrlReason::OID,
        InvalidityDate::OID,
        CertificateIssuer::OID,
        RequestAttribute::EXTENSION_REQUEST,
        RequestAttribute::CHALLENGE_PASSWORD,
        RequestAttribute::UNSTRUCTURED_NAME,
        KeyAlgorithm::Dh.oid(),
        KeyAlgorithm::Dhx.oid(),
    ]
}

fn der_tokens() -> Vec<Vec<u8>> {
    let mut tokens: Vec<Vec<u8>> = DER_FRAGMENTS
        .iter()
        .map(|fragment| fragment.to_vec())
        .collect();
    for oid in KeyAlgorithm::all()
        .map(|algorithm| algorithm.oid())
        .chain(more_oids())
    {
        tokens.push(oid.as_bytes().to_vec());
        let mut writer = Writer::new();
        writer.write(&oid);
        tokens.push(writer.into_vec());
    }
    for curve in [Curve::P256, Curve::P384, Curve::P521] {
        tokens.push(curve.oid().to_vec());
    }
    tokens
}

fn option_names() -> Vec<Vec<u8>> {
    let mut tokens = Vec::new();
    for command in HELP_COMMANDS {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let args = [command.as_bytes().to_vec(), b"-help".to_vec()];
        let _ = oxi_ssl_cli::commands::dispatch(
            &args,
            &mut Io {
                stdin: oxi_ssl_cli::Stdin::new(&mut &[][..]),
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
        );
        let help = String::from_utf8_lossy(&stderr).into_owned();
        for line in help.lines() {
            if let Some(name) = line
                .strip_prefix(" -")
                .and_then(|rest| rest.split_whitespace().next())
            {
                tokens.push(format!("-{name}").into_bytes());
            }
        }
        tokens.push(command.as_bytes().to_vec());
    }
    for algorithm in Algorithm::ALL {
        tokens.push(algorithm.name().as_bytes().to_vec());
        tokens.push(format!("-{}", algorithm.name()).into_bytes());
    }
    for token in [
        "--", "-", "PEM", "DER", "pem", "-help", "-name", "-in", "-out", "-inform", "-num",
        "-offset",
    ] {
        tokens.push(token.as_bytes().to_vec());
    }
    tokens.sort();
    tokens.dedup();
    tokens
}

/// TLS code points: record and handshake headers, the cipher suites, the
/// versions, and alerts.
fn tls_tokens() -> Vec<Vec<u8>> {
    let mut tokens: Vec<Vec<u8>> = [
        &[0x16, 0x03, 0x03][..],
        &[0x16, 0x03, 0x01],
        &[0x17, 0x03, 0x03],
        &[0x15, 0x03, 0x03, 0x00, 0x02],
        &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
        &[0x03, 0x04],
        &[0x01, 0x00],
        &[0x02, 0x00],
        &[0x08, 0x00],
        &[0x0b, 0x00],
        &[0x0f, 0x00],
        &[0x14, 0x00, 0x00, 0x20],
        &[0x18, 0x00, 0x00, 0x01, 0x00],
        &[0x02, 0x28],
        &[0x01, 0x00],
        &[0x40, 0x01],
    ]
    .iter()
    .map(|token| token.to_vec())
    .collect();
    tokens.extend(
        oxi_ssl_tls::CipherSuite::ALL
            .iter()
            .map(|suite| suite.code().to_be_bytes().to_vec()),
    );
    tokens
}

/// The dictionary for targets that read `format`.
pub fn for_format(format: Format) -> Vec<Vec<u8>> {
    match format {
        Format::Der => der_tokens(),
        Format::Pem => {
            let mut tokens: Vec<Vec<u8>> = PEM_LABELS
                .iter()
                .map(|label| label.as_bytes().to_vec())
                .collect();
            tokens.extend(der_tokens());
            tokens
        }
        Format::Args => option_names(),
        Format::Tls => tls_tokens(),
    }
}

#[cfg(test)]
mod tests {
    use super::for_format;
    use crate::mutate::Format;

    #[test]
    fn der_dictionary_holds_the_ml_kem_768_identifier() {
        let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
        assert!(for_format(Format::Der).iter().any(|token| token == &oid));
    }

    #[test]
    fn der_dictionary_holds_the_crl_number_and_dhx_identifiers() {
        let tokens = for_format(Format::Der);
        assert!(tokens.iter().any(|token| token == &[0x55, 0x1d, 0x14]));
        let dhx = [0x2a, 0x86, 0x48, 0xce, 0x3e, 0x02, 0x01];
        assert!(tokens.iter().any(|token| token == &dhx));
    }

    #[test]
    fn argument_dictionary_holds_options_read_from_help() {
        let tokens = for_format(Format::Args);
        assert!(tokens.iter().any(|token| token == b"-digest-commands"));
    }

    #[test]
    fn pem_dictionary_holds_the_labels() {
        assert!(
            for_format(Format::Pem)
                .iter()
                .any(|token| token == b"PUBLIC KEY")
        );
    }
}
